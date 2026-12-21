//! # policy
//!
//! The policy model: which rules and models are active, which response actions are
//! permitted, thresholds, per-host overrides. Policies are versioned and signed;
//! distributed by the control plane, enforced by the agent — this crate holds the
//! shared types and evaluation logic so both sides agree by construction.
//!
//! ## Two coexisting shapes (v1)
//!
//! - **Pre-policy-model pure functions and flat structs** — the masquerade
//!   helpers ([`is_trusted_system_path`], [`name_exclusion_applies`],
//!   [`expected_parents`], [`parent_exclusion_applies`]) and the two flat
//!   policy structs ([`EventLogPolicy`], [`ResponsePolicy`]) shipped before
//!   there was a shared policy document. They stay: masquerade helpers are
//!   compile-time truth (not distributed configuration), and the two flat
//!   structs are the concrete state the agent's binaries consume today, kept
//!   as-is per the policy model as a stepping stone.
//! - **Post-the policy model signed policy document** — [`Policy`],
//!   [`PolicyMetadata`], [`PolicyPayload`] and the sections in [`document`],
//!   with canonical JSON via [`to_canonical_bytes`], signature verification
//!   via [`verify`], and layered override merge via [`apply_overrides`].
//!   This is the on-the-wire format the (future) control plane and the
//!   agent will exchange.
//!
//! Wiring `PolicyPayload.sensors.windows_eventlog` into the sensor's own
//! `EventLogConfig` (replacing the `EventLogPolicy` glue in
//! `apps/agent/src/commands/windows.rs`) is a follow-up per the policy model
//! §Consequences.

pub mod canonical;
pub mod document;
pub mod error;
pub mod merge;
pub mod signature;

pub use canonical::to_canonical_bytes;
pub use document::{
    ComplianceMode, ModelsSection, Policy, PolicyMetadata, PolicyPayload, RedactionPolicy,
    ResponseSection, RulesSection, SCHEMA_VERSION, SensorSection, ThresholdsSection,
    WindowsEventlogSensorPolicy,
};
pub use error::PolicyError;
pub use merge::{SAFETY_CRITICAL_PATHS, apply_overrides};
pub use signature::{PUBLIC_KEY_LEN_BYTES, SIGNATURE_LEN_BYTES, sign, verify};

/// Directories only privileged installers write to — the gate for name-keyed
/// detection exclusions. An exclusion list of process NAMES (`svchost.exe`,
/// `chrome.exe`, …) is a trivial bypass on its own: a payload renamed to a
/// name on the list inherits the exclusion. Requiring the image to actually
/// live in a trusted system location closes the rename-in-%TEMP% masquerade.
///
/// Path trust is a heuristic, not identity — the durable answer is signature
/// and expected-parent verification (tracked as a dedicated issue). Writable
/// subtrees of C:\Windows (Temp, Tasks, tracing) are explicitly untrusted.
#[must_use]
pub(crate) fn is_trusted_system_path(path: &str) -> bool {
    let lower = path.to_ascii_lowercase();
    // Windows drive-letter grammar.
    if lower.as_bytes().get(1) == Some(&b':') {
        let rest = lower[2..].replace('/', "\\");
        if rest.starts_with("\\windows\\") {
            return !(rest.starts_with("\\windows\\temp\\")
                || rest.starts_with("\\windows\\tasks\\")
                || rest.starts_with("\\windows\\tracing\\"));
        }
        return rest.starts_with("\\program files\\")
            || rest.starts_with("\\program files (x86)\\")
            || rest
                .strip_prefix(&DEFENDER_PLATFORM_ROOT[1..])
                .is_some_and(|versioned| defender_platform_version_len(versioned).is_some());
    }
    // Unix/macOS grammar: root-owned system prefixes.
    [
        "/usr/",
        "/bin/",
        "/sbin/",
        "/lib/",
        "/opt/",
        "/system/",
        "/applications/",
    ]
    .iter()
    .any(|prefix| lower.starts_with(prefix))
}

/// Where Microsoft Defender installs each platform release, after the drive letter, lowercase:
/// `MsMpEng.exe` and `MpCmdRun.exe` run from `…\Platform\<version>\`, not from Program Files,
/// once the first platform update has landed. Only Defender's own updater writes there, with
/// rights that would also let it write Program Files, so a versioned directory under it is
/// trusted like one.
pub const DEFENDER_PLATFORM_ROOT: &str = r":\programdata\microsoft\windows defender\platform\";

/// The length of the `<version>\` directory `after_root` starts with (`4.18.26070.9-0\`), when
/// what follows [`DEFENDER_PLATFORM_ROOT`] is one: digits, dots and dashes only, so `..` and
/// any other directory an attacker could name are refused.
#[must_use]
pub fn defender_platform_version_len(after_root: &str) -> Option<usize> {
    let version_len = after_root.find('\\')?;
    let version = &after_root[..version_len];
    let is_version = version.starts_with(|first: char| first.is_ascii_digit())
        && version
            .chars()
            .all(|part| part.is_ascii_digit() || part == '.' || part == '-')
        && !version.contains("..");
    is_version.then_some(version_len + 1)
}

/// Whether a name-keyed exclusion may apply, given the image path the sensor
/// reported. An unknown or empty path keeps the exclusion (a sensor limitation
/// is not evidence of masquerade); a known path must be trusted.
#[must_use]
pub fn name_exclusion_applies(image_path: Option<&str>) -> bool {
    match image_path {
        None | Some("") => true,
        Some(path) => is_trusted_system_path(path),
    }
}

/// Whether `path` plausibly belongs to a system service's own binary — stricter
/// than [`is_trusted_system_path`], and for a different question. That check asks
/// "is this a legitimate place for a *named* process to live" (ruling out a
/// masquerade); this one asks "should a process started here, by init, ever be
/// exempted from a correlator kill on Bayesian evidence alone" (#652).
/// Two gaps a masquerade check doesn't need to care about matter a lot here
/// (review of #755, Sollykhan 2026-10-19, each reproduced with a probe at the
/// time):
/// - `/opt/` and `/usr/local/` host third-party and admin-installed software as
///   easily as any attacker-created systemd unit's `ExecStart` can — being
///   under one is not evidence of being *the* service a package manager put
///   there.
/// - A unit that runs a shell or interpreter (`ExecStart=/usr/bin/python3
///   /var/tmp/x.py`) has that interpreter, not the script, as its own trusted
///   image — so without this exclusion, every payload run through a system
///   interpreter would be permanently immune to the BAYES kill gate. Same
///   list `config::load::is_interpreter` rejects for `allow_exe`;
///   duplicated rather than shared because `correlator` (a detection crate)
///   cannot depend on `config` (a leaf crate — the dependency only runs the
///   other way, see `tools/check-deps.py`). Keep the two lists in sync by
///   hand if either changes.
#[must_use]
pub fn service_main_path_is_trusted(path: &str) -> bool {
    if !is_trusted_system_path(path) {
        return false;
    }
    let lower = path.to_ascii_lowercase();
    !(has_parent_component(&lower)
        || is_admin_or_third_party_prefix(&lower)
        || is_shell_or_interpreter(file_name(&lower)))
}

/// A `..` component in either separator. `is_trusted_system_path` is a raw `starts_with`, and
/// the eBPF sensor reports `bprm->filename` as given — `/usr/../tmp/payload` passes it
/// (non-blocking review finding; reaching `ppid == 1` still needs a unit, so this mostly
/// overlaps `is_shell_or_interpreter` and `is_admin_or_third_party_prefix`, but costs one line to
/// close outright rather than rely on those alone).
fn has_parent_component(lower: &str) -> bool {
    lower.split(['/', '\\']).any(|component| component == "..")
}

/// `/usr/local/` and `/opt/`: trusted for a masquerade check, but they host third-party and
/// admin-installed software, so not evidence of a package's own service.
fn is_admin_or_third_party_prefix(lower: &str) -> bool {
    lower.starts_with("/usr/local/") || lower.starts_with("/opt/")
}

/// The last path component, in either separator.
fn file_name(lower: &str) -> &str {
    lower.rsplit(['/', '\\']).next().unwrap_or(lower)
}

/// A shell or script runner: the image a unit that runs a script has, so never the service
/// itself. Same list `config::load::is_interpreter` rejects for `allow_exe`, see
/// [`service_main_path_is_trusted`]. `name` is a lowercased file name.
fn is_shell_or_interpreter(name: &str) -> bool {
    SHELL_AND_INTERPRETER_NAMES.contains(&name) || is_interpreter_family_member(name)
}

/// An interpreter family name, bare or with a version suffix (`python3`, `python3.11`,
/// `perl5.36.0`). Anything else (`php-fpm8.4`, `nodm`, `javac`) is a different binary that
/// happens to share the prefix (review of #755, old-dov 2026-10-19: `starts_with` alone
/// over-matches here, the unsafe direction for this check unlike `allow_exe`'s identical
/// list — it strips protection from a real daemon, not from a script runner). Only digits
/// and `.` after the prefix: no interpreter name in either list has a further suffix that
/// isn't a version number. Two still do (`nodejs`, `php-cgi` without a trailing version):
/// those are listed in `SHELL_AND_INTERPRETER_NAMES` or given their own family entry instead.
fn is_interpreter_family_member(name: &str) -> bool {
    INTERPRETER_FAMILIES.iter().any(|family| {
        name.strip_prefix(family)
            .is_some_and(|rest| rest.chars().all(|c| c.is_ascii_digit() || c == '.'))
    })
}

const SHELL_AND_INTERPRETER_NAMES: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "ash",
    "zsh",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "busybox",
    "env",
    "xargs",
    "find",
    "awk",
    "gawk",
    "mawk",
    "nawk",
    "sed",
    "luajit",
    "wish",
    "expect",
    "gdb",
    "sudo",
    "su",
    "nsenter",
    "chroot",
    "pwsh",
    "powershell",
    // Script runners with no version-suffix convention of their own
    // (review of #755, SherlockOmss 2026-10-19: each probed as a false
    // "service main" at head). `nodejs` is the only binary name some
    // Node.js packages on Debian/Ubuntu ship (old-dov 2026-10-19).
    "nodejs",
    "phpdbg",
    "rscript",
    "micropython",
    "julia",
    "guile",
    "racket",
    "jshell",
];

const INTERPRETER_FAMILIES: &[&str] = &[
    "python", "perl", "ruby", "node", "php", "java", "bun", "deno",
    // Moved here from SHELL_AND_INTERPRETER_NAMES (`lua`, `tclsh`) or added (`php-cgi`, `pypy`)
    // so a version suffix is also recognized (`lua5.4`, `tclsh8.6`,
    // `php-cgi8.4`, `pypy3`) — review of #755, SherlockOmss 2026-10-19.
    // `php-fpm` (the daemon) does not share the `php-cgi` prefix, so this
    // does not reopen the `php-fpm8.4` false-positive old-dov's review fixed.
    "lua", "tclsh", "php-cgi", "pypy",
];

/// Whether an exec of `image_path` under a parent running `parent_image_path` is the
/// process that holds one interactive login session: the per-connection process the
/// `sshd` listener execs for each SSH login (<https://github.com/synthaea-lab/agent/issues/50>). Killing it cuts the operator's
/// session; what an attacker runs lives in its children, which stay killable. Two
/// shapes, depending on the OpenSSH version:
/// - 9.8 and later: `sshd-session` exec'd by `sshd` (Alpine, where <https://github.com/synthaea-lab/agent/issues/50> was seen).
/// - before 9.8 (Debian 12, Ubuntu 22.04/24.04, Rocky 9): there is no
///   `sshd-session`; the listener re-execs its own binary (`sshd -R`), so the
///   pair is `sshd` exec'd by `sshd` (2026-11-08 lab run, OpenSSH 9.2: BAYES
///   named the operator's own `comm=sshd` session).
///
/// The listener itself is never one: its parent is init, not `sshd`, so it stays a
/// service main (`ppid == 1`), and so does its own re-exec on `SIGHUP`.
///
/// Name-keyed on both sides, so both images must pass [`service_main_path_is_trusted`]:
/// a `/tmp/sshd-session`, a parent `sshd` living in `/tmp`, or the real binary
/// exec'd from a shell, is not one. The parent is identified by its image, not by
/// having been seen started by init: the listener usually starts at boot, before
/// the agent, so its exec is never seen, while the sensor still resolves its image
/// (from `/proc` for a process that predates it). A user running their own copy of
/// the real `sshd` gets its per-connection processes shielded too; those run no
/// code the user chose, and everything under them stays killable.
///
/// `login` is not listed: getty execs it in place, so it is a service main itself
/// (`ppid == 1`) where its image passes the path check.
#[must_use]
pub fn is_login_session(image_path: &str, parent_image_path: Option<&str>) -> bool {
    /// (session image, the image that execs it).
    const LOGIN_SESSIONS: &[(&str, &str)] = &[("sshd-session", "sshd"), ("sshd", "sshd")];
    fn name(path: &str) -> &str {
        path.rsplit(['/', '\\']).next().unwrap_or(path)
    }
    let Some(parent_image_path) = parent_image_path else {
        return false;
    };
    let (image, parent) = (name(image_path), name(parent_image_path));
    LOGIN_SESSIONS
        .iter()
        .any(|&(i, p)| image == i && parent == p)
        && service_main_path_is_trusted(image_path)
        && service_main_path_is_trusted(parent_image_path)
}

/// Package-manager image basenames recognised at a trusted system path — the evidence
/// that a process doing the download+spawn+write shape of a dropper is in fact an
/// ordinary package install. Cross-platform, matched on the exec-time **image basename**
/// (case-insensitively) at a trusted path, never on `comm`. Full names, so the kernel's
/// 15-byte `comm` truncation cannot borrow the match; the Windows entries carry `.exe`
/// because the image basename does.
///
/// Script-wrapper front ends (`/usr/bin/pip3`, `/usr/bin/npm`) are here because the
/// sensor reports `bprm->filename`, which for a direct exec of the wrapper is the
/// wrapper's own trusted path, not the interpreter it re-execs into. Interpreter-hosted
/// invocations where the image is the generic interpreter (`python3 -m pip`, `node
/// …/npm-cli.js`) are **not** covered here: the image is then `python3`/`node`, which run
/// any code, so recognising them by image alone would shield every payload a trusted
/// interpreter runs. That gap, and the venv interpreter whose image lives under `$HOME`,
/// are why resolving the exec image to its realpath in the sensor is tracked as a
/// follow-up (`docs/correlation.md`, "Package-manager kill shield").
const PACKAGE_MANAGER_IMAGE_NAMES: &[&str] = &[
    // Linux / distro package managers and apt's first-party helpers.
    "apt",
    "apt-get",
    "apt-key",
    "aptitude",
    "dpkg",
    "rpm",
    "dnf",
    "yum",
    "zypper",
    "pacman",
    "apk",
    "snap",
    "snapd",
    // Language package managers that ship as a trusted-path wrapper of their own.
    "pip",
    "pip2",
    "pip3",
    "npm",
    // Windows package management: winget and the MSI installer, under System32 or the
    // App Installer's WindowsApps package directory.
    "winget.exe",
    "msiexec.exe",
    "appinstaller.exe",
    "appinstallercli.exe",
];

/// APT's transport and verification back ends (`http`, `https`, `store`, `gpgv`, …), each
/// spawned by `apt-get` to fetch, verify and decode an index or key. A root-owned system
/// directory only a privileged installer writes to, so a process whose image lives here is
/// one of apt's own.
const APT_METHODS_DIR: &str = "/usr/lib/apt/methods/";

/// Whether `image` is a genuine package-manager process (or an apt back end) at a trusted
/// system path — the anti-spoof evidence that separates an ordinary package install from a
/// dropper for the correlator's kill shield (`KillShield::PackageManager`) and its
/// dropper-chain finding gate, and for the `rules` crate's base64-decode lineage gate.
///
/// Keyed on the exec-time **image** at a trusted system path, never on `comm` (which
/// `prctl(PR_SET_NAME)` lets any process forge) and never on the command line: a
/// `/tmp/dpkg`, a `~/bin/apt-get`, or an attacker binary that renamed itself `winget.exe`
/// does not match. Positive evidence only — an unknown or empty image is **not** a package
/// manager (the opposite posture to [`name_exclusion_applies`], which keeps a name
/// exclusion when the image is unknown: a suppression that refuses a kill must never be
/// bought by a sensor limitation). A `..` component is refused outright so a path that
/// escapes the trusted prefix cannot borrow its trust, as in
/// [`service_main_path_is_trusted`].
#[must_use]
pub fn image_is_package_manager(image: Option<&str>) -> bool {
    let Some(path) = image.filter(|path| !path.is_empty()) else {
        return false;
    };
    let lower = path.to_ascii_lowercase();
    if has_parent_component(&lower) {
        return false;
    }
    if !is_trusted_system_path(path) {
        return false;
    }
    let name = file_name(&lower);
    PACKAGE_MANAGER_IMAGE_NAMES.contains(&name) || lower.starts_with(APT_METHODS_DIR)
}

/// APT's front ends, a subset of [`PACKAGE_MANAGER_IMAGE_NAMES`]: the images that run the
/// commands APT's configuration names (`DPkg::Pre-Invoke`, `DPkg::Post-Invoke`,
/// `APT::Update::Pre-Invoke`, …, from `/etc/apt/apt.conf.d/`, `APT_CONFIG` or `-o`) as their own
/// children, through `sh -c`. dpkg, which they run to install, is not one: its children are a
/// package's maintainer scripts.
const APT_FRONT_END_IMAGE_NAMES: &[&str] = &["apt", "apt-get", "aptitude"];

/// Whether `image` is an APT front end ([`APT_FRONT_END_IMAGE_NAMES`]) that is a genuine
/// package manager by [`image_is_package_manager`] (trusted system path, no `..`). Its child
/// may be an APT hook, a command configuration names, rather than package code: the `rules`
/// crate's persistence gate does not exempt a write whose nearest package-manager ancestor is
/// one of these.
#[must_use]
pub fn image_is_apt_front_end(image: Option<&str>) -> bool {
    image_is_package_manager(image)
        && image.is_some_and(|path| {
            APT_FRONT_END_IMAGE_NAMES.contains(&file_name(&path.to_ascii_lowercase()))
        })
}

/// Whether `image` is one of APT's transport back ends ([`APT_METHODS_DIR`]) that is a genuine
/// package manager by [`image_is_package_manager`]. A method fetches and verifies; it installs
/// nothing, so nothing it runs is package code.
#[must_use]
pub fn image_is_apt_method(image: Option<&str>) -> bool {
    image_is_package_manager(image)
        && image.is_some_and(|path| path.to_ascii_lowercase().starts_with(APT_METHODS_DIR))
}

/// Distribution-owned binary directories that host genuine OS package installers.
/// Deliberately excludes `/usr/local/`, `/opt/`, and `/usr/share/`: an attacker or admin
/// binary named `dpkg` or `rpm` placed there must never inherit the persistence-write
/// exemption.
const OS_PACKAGE_INSTALLER_DIRS: &[&str] = &["/usr/bin/", "/usr/sbin/", "/bin/", "/sbin/"];

/// Distribution OS package installers that legitimately write system persistence locations
/// (`/etc/cron.d/`, `/etc/systemd/system/`, `/etc/pam.d/`, `/usr/bin/`, …) during normal
/// package installation or upgrade.
///
/// Deliberately excludes:
/// - APT front ends (`apt`, `apt-get`, `aptitude`) and APT methods (`/usr/lib/apt/methods/*`),
///   whose children may be APT hooks rather than package maintainer scripts;
/// - language and third-party package managers (`pip`, `pip2`, `pip3`, `npm`, `snap`, `snapd`),
///   which execute arbitrary package-author code (`setup.py`, `postinstall`) and do not install
///   OS cron/PAM/sudoers files.
const OS_PACKAGE_INSTALLER_NAMES: &[&str] =
    &["dpkg", "rpm", "dnf", "yum", "zypper", "pacman", "apk"];

/// Whether `image` is a distribution OS package installer living directly inside a
/// distribution-owned binary directory ([`OS_PACKAGE_INSTALLER_DIRS`], no `..`, no nested
/// subdirectory). Used by the `rules` crate's persistence-write gate so neither a masqueraded
/// binary under `/usr/local/bin/` or `/opt/`, nor a language package manager (`pip`, `npm`),
/// nor an APT front end/method can silence a persistence write.
#[must_use]
pub fn image_is_os_package_installer(image: Option<&str>) -> bool {
    let Some(path) = image.filter(|path| !path.is_empty()) else {
        return false;
    };
    let lower = path.to_ascii_lowercase();
    if has_parent_component(&lower) {
        return false;
    }
    OS_PACKAGE_INSTALLER_DIRS.iter().any(|dir| {
        lower
            .strip_prefix(dir)
            .is_some_and(|rest| !rest.contains('/') && OS_PACKAGE_INSTALLER_NAMES.contains(&rest))
    })
}

/// dpkg options that make it run a command of the caller's choosing as its own child
/// (dpkg(1)): before and after its run, and once per status change.
const DPKG_HOOK_OPTIONS: &[&str] = &["--pre-invoke", "--post-invoke", "--status-logger"];

/// rpm options that run a command or expand macros of the caller's choosing (rpm(8)): a
/// `%(…)` macro is a shell command, `--rcfile`/`--macros`/`--load` load caller macro files,
/// and `--pipe` pipes rpm's output into a command.
const RPM_HOOK_LONG_OPTIONS: &[&str] = &[
    "--eval",
    "--define",
    "--predefine",
    "--macros",
    "--load",
    "--rcfile",
    "--pipe",
];
/// The short forms of `--eval` and `--define`, alone, grouped (`-vE`, `-qE`) or with their
/// value attached (`-E%(…)`).
const RPM_HOOK_SHORT_FLAGS: &[u8] = b"ED";

/// pacman options that load caller-supplied hooks or configuration (pacman(8)).
/// `--hookdir` has no other `--hook*` sibling in pacman, so `getopt_long` accepts any unique
/// prefix (`--hook`, `--hookd`, `--hookdi`, `--hookdir`).
const PACMAN_HOOK_LONG_OPTIONS: &[&str] = &["--config", "--hookdir"];
const PACMAN_HOOKDIR_OPTION: &str = "--hookdir";
const PACMAN_HOOKDIR_MIN_PREFIX: &str = "--hook";

/// Whether `arg` matches `option` (exact or `option=...`), or for pacman's `--hookdir`, a
/// unique `getopt_long` prefix (`--hook`, `--hookd`, `--hookdi`, `--hookdir`, with or without
/// `=...`).
fn matches_long_option(arg: &str, option: &str, allow_pacman_hookdir_abbrev: bool) -> bool {
    let name = arg.split('=').next().unwrap_or(arg);
    if name == option {
        return true;
    }
    allow_pacman_hookdir_abbrev
        && option == PACMAN_HOOKDIR_OPTION
        && name.starts_with(PACMAN_HOOKDIR_MIN_PREFIX)
        && PACMAN_HOOKDIR_OPTION.starts_with(name)
}

/// Basenames of the package managers that load plugins (`dnf` and `dnf5`, `dnf-3` where the
/// Python one is installed under that name, and `yum`).
const PLUGIN_LOADING_PACKAGE_MANAGERS: &[&str] = &["dnf", "dnf-3", "dnf4", "dnf5", "yum"];

/// The `dnf.conf`/`yum.conf` options that say where plugins and their configuration are read
/// from. `pluginpath` is a list of directories whose Python modules (dnf, yum) or shared objects
/// (dnf5) run inside the package manager, as the user who runs it; `pluginconfpath` holds the
/// per-plugin configuration, among it the commands `post-transaction-actions` and dnf5's
/// `actions` plugin run.
const PLUGIN_LOCATION_OPTIONS: &[&str] = &["pluginpath", "pluginconfpath"];

/// The directories a distribution's own plugins are read from, which a command line may name
/// without it meaning anything (a build tool pointing dnf at the defaults of a chroot is not
/// one, but the defaults themselves are).
const DISTRIBUTION_PLUGIN_DIRECTORIES: &[&str] = &[
    "/etc/dnf/plugins",
    "/etc/dnf/libdnf5-plugins",
    "/etc/yum/pluginconf.d",
    "/usr/lib/yum-plugins",
    "/usr/share/yum-plugins",
    "/usr/lib/libdnf5/plugins",
    "/usr/lib64/libdnf5/plugins",
    // dnf5's command plugins (`dnf5-plugins` package: `config-manager`, `copr`, ...), root-owned
    // shared objects next to `libdnf5/plugins`; a live `--setopt=pluginpath=/usr/lib64/dnf5/plugins`
    // on Fedora 43 raised Medium for the distribution's own directory.
    "/usr/lib/dnf5/plugins",
    "/usr/lib64/dnf5/plugins",
];

/// A plugin directory a dnf/yum command line sets with `--setopt=pluginpath=...` or
/// `--setopt=pluginconfpath=...`: one directory of the list, not one of the distribution's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PluginLocation {
    /// `pluginpath` or `pluginconfpath`.
    pub option: &'static str,
    /// The directory, as written.
    pub directory: String,
}

impl PluginLocation {
    /// Whether the directory is one an unprivileged user can write into: a staging directory
    /// (`/tmp`, `/var/tmp`, `/dev/shm`), a home directory, or a relative path (relative to a
    /// working directory the event does not carry). What a plugin loaded from there runs is
    /// not the distribution's.
    #[must_use]
    pub fn is_user_writable(&self) -> bool {
        is_user_writable_directory(&self.directory)
    }
}

/// Whether `directory` is a place an unprivileged user can put files, read lexically.
fn is_user_writable_directory(directory: &str) -> bool {
    if !directory.starts_with('/') || has_parent_component(directory) {
        return true;
    }
    ["/tmp", "/var/tmp", "/dev/shm", "/home", "/root"]
        .iter()
        .any(|root| directory == *root || directory.starts_with(&format!("{root}/")))
}

/// Whether `directory` is a plugin directory of the distribution's own packages: one of
/// [`DISTRIBUTION_PLUGIN_DIRECTORIES`], or the `dnf-plugins` directory of a Python 3 module tree
/// (`/usr/lib/python3.14/site-packages/dnf-plugins`).
fn is_distribution_plugin_directory(directory: &str) -> bool {
    if has_parent_component(directory) || directory.contains("//") {
        return false;
    }
    let trimmed = directory.trim_end_matches('/');
    if DISTRIBUTION_PLUGIN_DIRECTORIES.contains(&trimmed) {
        return true;
    }
    let Some(rest) = trimmed
        .strip_prefix("/usr/lib/")
        .or_else(|| trimmed.strip_prefix("/usr/lib64/"))
    else {
        return false;
    };
    let Some((python, tree)) = rest.split_once('/') else {
        return false;
    };
    python.starts_with("python3")
        && ["site-packages/dnf-plugins", "dist-packages/dnf-plugins"].contains(&tree)
}

/// The value of an option given as `--name=value` or as `--name value`, the second form
/// consuming the next argument. `None` for any other argument.
fn long_option_value<'a>(args: &'a [String], index: usize, name: &str) -> Option<&'a str> {
    let arg = args.get(index)?;
    if arg == name {
        return args.get(index + 1).map(String::as_str);
    }
    arg.strip_prefix(name)?.strip_prefix('=')
}

/// The plugin directories the arguments of a dnf or yum run (after the program, case kept) set
/// with `--setopt=pluginpath=DIR[,DIR]` or `--setopt=pluginconfpath=DIR` (also `--setopt DIR` as
/// two arguments, a `main.` or repository prefix on the name, and a list of directories), minus
/// the distribution's own ([`DISTRIBUTION_PLUGIN_DIRECTORIES`]). An empty value, which resets the
/// option, names none. Used by the `rules` crate's command-line rule and, through
/// [`argv_names_package_manager_hook`], by its package-install gate: a plugin the caller points
/// at runs inside the package manager.
#[must_use]
pub fn package_manager_plugin_locations(args: &[String]) -> Vec<PluginLocation> {
    let mut found = Vec::new();
    for index in 0..args.len() {
        let Some(setting) = long_option_value(args, index, "--setopt") else {
            continue;
        };
        let Some((name, value)) = setting.split_once('=') else {
            continue;
        };
        let name = name.rsplit('.').next().unwrap_or(name).to_ascii_lowercase();
        let Some(option) = PLUGIN_LOCATION_OPTIONS
            .iter()
            .find(|option| **option == name)
        else {
            continue;
        };
        for directory in value
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter(|directory| !directory.is_empty())
        {
            if !is_distribution_plugin_directory(directory) {
                found.push(PluginLocation {
                    option,
                    directory: directory.to_string(),
                });
            }
        }
    }
    found
}

/// The configuration file a dnf or yum run is told to read instead of `dnf.conf`: `-c FILE`,
/// `-cFILE`, `--config FILE` or `--config=FILE`. A file there can set `pluginpath`,
/// `pluginconfpath` and `plugins`, so one an unprivileged user can write is a plugin directory of
/// theirs by another name ([`PluginLocation::is_user_writable`]'s places).
#[must_use]
pub fn package_manager_config_file(args: &[String]) -> Option<&str> {
    (0..args.len()).find_map(|index| {
        let arg = args[index].as_str();
        if let Some(file) = long_option_value(args, index, "--config") {
            return Some(file);
        }
        if arg == "-c" {
            return args.get(index + 1).map(String::as_str);
        }
        arg.strip_prefix("-c")
            .filter(|file| !file.is_empty() && !arg.starts_with("--"))
    })
}

/// Whether `directory`, a config file or plugin directory named on a command line, is one an
/// unprivileged user can write into ([`PluginLocation::is_user_writable`]).
#[must_use]
pub fn is_user_writable_path(path: &str) -> bool {
    is_user_writable_directory(path)
}

/// Whether `name`, a lowercase program basename, is a package manager that loads plugins.
#[must_use]
pub fn is_plugin_loading_package_manager(name: &str) -> bool {
    PLUGIN_LOADING_PACKAGE_MANAGERS.contains(&name)
}

/// Whether the exec of the package manager `image` with the arguments `args` (after the
/// program, case kept) is given a command or hook file to run on the command line: a dpkg
/// `--pre-invoke`, `--post-invoke` or `--status-logger`, an rpm `--eval`, `--define`,
/// `--predefine`, `--macros`, `--load`, `--rcfile`, `--pipe`, `-E` or `-D` (including grouped
/// short flags such as `-vE` or `-qE`), or a pacman `--hookdir` (including `getopt_long`
/// prefixes `--hook`..`--hookdir`) or `--config`, or a dnf, dnf5 or yum told where its plugins
/// are with `--setopt=pluginpath=` or `--setopt=pluginconfpath=` to a directory that is not the
/// distribution's ([`package_manager_plugin_locations`]; a `-c`/`--config` file is not one, build
/// tools pass it for their own chroot). What such a package manager runs is the
/// caller's, not a package's, so the `rules` crate's persistence gate does not exempt it.
/// Matched on the image basename, like [`image_is_package_manager`].
#[must_use]
pub fn argv_names_package_manager_hook(image: Option<&str>, args: &[String]) -> bool {
    let Some(path) = image.filter(|path| !path.is_empty()) else {
        return false;
    };
    let lower = path.to_ascii_lowercase();
    let basename = file_name(&lower);
    if is_plugin_loading_package_manager(basename) {
        return !package_manager_plugin_locations(args).is_empty();
    }
    let (long, short): (&[&str], &[u8]) = match basename {
        "dpkg" => (DPKG_HOOK_OPTIONS, &[]),
        "rpm" => (RPM_HOOK_LONG_OPTIONS, RPM_HOOK_SHORT_FLAGS),
        "pacman" => (PACMAN_HOOK_LONG_OPTIONS, &[]),
        _ => return false,
    };
    let is_pacman = basename == "pacman";
    args.iter().any(|arg| {
        long.iter()
            .any(|option| matches_long_option(arg, option, is_pacman))
            || (!short.is_empty()
                && arg.starts_with('-')
                && !arg.starts_with("--")
                && arg[1..]
                    .bytes()
                    .take_while(u8::is_ascii_alphabetic)
                    .any(|flag| short.contains(&flag)))
    })
}

/// Interpreters that host a first-party package manager run as a script or module: Node.js
/// (`npm`) and Python (`pip`). The interpreter's own image is generic — it runs any code —
/// so it is recognised as a package manager only together with the first-party entry point
/// in its argv ([`exec_is_package_manager`]), and only when the interpreter itself is at a
/// trusted system path.
const NODE_INTERPRETER_NAMES: &[&str] = &["node", "nodejs"];

/// Whether `argv` names an interpreter-hosted first-party package manager, given an
/// interpreter `image` already checked to be at a trusted system path. Sound where
/// [`image_is_package_manager`] is not enough because the exec image is the interpreter:
///
/// - **Node.js running `npm`**: the first non-option argument is the script the interpreter
///   runs; it must itself be a package manager at a trusted path (`/usr/bin/node
///   /usr/bin/npm install …`, which is how `npm`'s shebang re-execs into Node). A
///   `/usr/bin/node /tmp/evil.js` is not one, and an extra `/usr/bin/npm` appended after a
///   different script is not the script argument, so neither is shielded.
/// - **Python running `pip`**: the module form `python -m pip` (or the fused `-mpip`).
///
/// Reads the exec-time `argv` (captured when the process execs, before it can rewrite its
/// own `argv`/`comm`), not `comm`. A virtualenv `python -m pip` is covered through the image
/// the caller passes: a virtualenv's `bin/python` is a symlink under `$HOME`, so the caller
/// passes the realpath the kernel resolved (`ExecEvent::resolved_image_path`, #453), which is
/// the system interpreter. A `/tmp/python` that is a real file resolves to itself and stays
/// outside the trusted path.
fn argv_runs_first_party_package_manager(interpreter_name: &str, argv: &[String]) -> bool {
    if NODE_INTERPRETER_NAMES.contains(&interpreter_name) {
        return argv
            .iter()
            .skip(1)
            .find(|argument| !argument.starts_with('-'))
            .is_some_and(|script| image_is_package_manager(Some(script.as_str())));
    }
    if is_python_interpreter_name(interpreter_name) {
        return argv_runs_python_module(argv, "pip");
    }
    false
}

/// Whether `name` is a Python interpreter basename (`python`, `python3`, `python3.11`),
/// reusing the same family check [`service_main_path_is_trusted`] uses.
fn is_python_interpreter_name(name: &str) -> bool {
    name == "python" || is_interpreter_family_member(name) && name.starts_with("python")
}

/// Whether `argv` runs `module` as a Python `-m` module: a `-m` token immediately followed by
/// the module name, or the fused `-m<module>` spelling.
fn argv_runs_python_module(argv: &[String], module: &str) -> bool {
    let fused = format!("-m{module}");
    argv.windows(2)
        .any(|pair| pair[0] == "-m" && pair[1] == module)
        || argv.iter().any(|argument| argument == &fused)
}

/// Whether an exec of `image` with `argv` is a genuine package manager — the image-keyed
/// [`image_is_package_manager`], widened to an interpreter at a trusted system path running
/// its own first-party package manager ([`argv_runs_first_party_package_manager`]). Used by
/// the correlator to record the kill shield and gate the dropper-chain finding at exec time,
/// when both the image and the argv are in hand. `image` is the path to judge by location:
/// pass `ExecEvent::resolved_image_path`, the symlink-resolved image where the sensor has
/// one, so an interpreter reached through a symlink (a virtualenv's `python`) is judged by
/// where it really lives and not by the link.
#[must_use]
pub fn exec_is_package_manager(image: Option<&str>, argv: &[String]) -> bool {
    if image_is_package_manager(image) {
        return true;
    }
    let Some(path) = image.filter(|path| !path.is_empty()) else {
        return false;
    };
    let lower = path.to_ascii_lowercase();
    if has_parent_component(&lower) || !is_trusted_system_path(path) {
        return false;
    }
    argv_runs_first_party_package_manager(file_name(&lower), argv)
}

/// The port of the address-selection probe `sshd-session`/`sshd-auth` run on every
/// login: a `connect()` to the unspecified address (`0.0.0.0`, `::`) on this port
/// reaches no remote peer (#525).
pub const ADDRESS_SELECTION_PROBE_PORT: u16 = 65535;

/// Whether a connection is that address-selection probe: the unspecified address **on
/// [`ADDRESS_SELECTION_PROBE_PORT`]**, not the unspecified address alone. On Linux a
/// connect to `0.0.0.0:<port>` reaches the local host like `127.0.0.1:<port>`, which
/// detection still counts, so any other port must count too or a local-relay beacon
/// could hide behind it (#536). One predicate for BEACON (`rules`) and the
/// correlator's network leg (#538), so the two cannot drift apart.
#[must_use]
pub fn is_address_selection_probe(daddr: std::net::IpAddr, dport: u16) -> bool {
    daddr.is_unspecified() && dport == ADDRESS_SELECTION_PROBE_PORT
}

/// Whether a `connect()` names no destination port (`dport == 0`), so it reaches no
/// remote service — not a connection attempt a scan/spread rule should count.
///
/// glibc's `getaddrinfo()` source-address selection (RFC 3484) issues exactly this: for
/// each candidate address an answer resolved to, it `connect()`s a UDP socket to
/// `{candidate, port 0}` and reads back the kernel's chosen source address with
/// `getsockname`, then dissolves the association with a second `connect()` to
/// `AF_UNSPEC` — sending no packet. The connect sensor hooks `sys_enter_connect` for
/// every `AF_INET`/`AF_INET6` socket, so one ordinary name resolution that returns N
/// addresses surfaces as N `ConnectEvent`s to distinct peers all on port 0 (lab:
/// `npm install` on debian12 resolved the registry CDN to 20 addresses and fanned a
/// port-0 probe to each, tripping SCAN-SPREAD on "port 0", 2026-12-01, #465).
///
/// A genuine host or port scanner always targets a real port — you cannot scan port 0 —
/// so excluding these costs no real detection.
#[must_use]
pub fn is_portless_connect(dport: u16) -> bool {
    dport == 0
}

/// Main executables of the browsers whose own scratch files [`is_browser_scratch_file`]
/// recognises, compared exactly (Linux paths are case-sensitive). One line per image, added
/// once a lab capture shows both the image and the scratch name it writes.
///
/// Captured: Chromium 156 from the EPEL/RHEL package on Rocky Linux 9.7, 2026-12-04, from the
/// `exec` events of a headless render: the launcher script `/usr/bin/chromium-browser`
/// re-execs this binary in place (same pid), so the image that writes the scratch file is this
/// one. Not captured, hence not here: Debian's and Ubuntu's `/usr/lib/chromium/chromium`, the
/// Chromium Snap, Chrome, Edge, Brave (each may name its scratch files differently).
const BROWSER_SCRATCH_IMAGES: &[&str] = &["/usr/lib64/chromium-browser/chromium-browser"];

/// The directory and name prefix of the temporary files Chromium opens itself
/// (`mkstemp(".org.chromium.Chromium.XXXXXX")`), captured with the image above.
const BROWSER_SCRATCH_PREFIX: &str = "/tmp/.org.chromium.Chromium.";

/// Characters `mkstemp` fills `XXXXXX` with.
const BROWSER_SCRATCH_SUFFIX_LEN: usize = 6;

/// The directory Chromium's URL fetcher makes (`mkdtemp`) for a download it stages itself,
/// captured on the same Rocky 9.7 headless render: a few seconds after the first name
/// resolution it writes one file in it, named by the sha256 of its content (64 lowercase hex
/// characters). Seen in 1 run of 9 of `benign-browser-headless`, 2026-12-07.
const BROWSER_FETCHER_DIR_PREFIX: &str = "/tmp/org.chromium.Chromium.chromium_chrome_url_fetcher_.";

/// Length of a sha256 digest in hex, the fetcher's file name.
const BROWSER_FETCHER_FILE_LEN: usize = 64;

/// Whether `image` is a browser build one of [`BROWSER_SCRATCH_IMAGES`] lists, at the exact
/// path (the symlink-resolved image where the sensor has it). Provenance, not evidence: a copy
/// of the browser under `/tmp` or `$HOME`, or a binary named like it, is not one.
#[must_use]
pub fn is_trusted_browser_image(image: &str) -> bool {
    BROWSER_SCRATCH_IMAGES.contains(&image)
}

/// Whether `path` is one of the temporary files a browser opens for its own use. Two shapes,
/// both read from a capture:
///
/// - directly under `/tmp`, named `.org.chromium.Chromium.` followed by exactly six ASCII
///   letters or digits (the `mkstemp` names);
/// - the one file of the URL fetcher's staging directory,
///   `/tmp/org.chromium.Chromium.chromium_chrome_url_fetcher_.<six letters or digits>/<64
///   lowercase hex characters>`.
///
/// A hidden file in `/tmp` with a script or executable extension, a deeper path, or a file
/// name that is not a sha256 digest does not match. Only meaningful for a process
/// [`is_trusted_browser_image`] vouches for: the name alone proves nothing, anyone can create
/// a file that name.
///
/// Why it exists: every Chromium start creates a few of these, and a start that also resolves
/// a name (a DNS datagram) satisfies the correlator's staging and dropper-chain rules (payload
/// write in a temporary directory plus a network leg), 4 runs in 15 of the headless-browser
/// scenario on Rocky 9.7. The files are never executed.
#[must_use]
pub fn is_browser_scratch_file(path: &str) -> bool {
    is_mkstemp_scratch_file(path) || is_url_fetcher_file(path)
}

/// `/tmp/.org.chromium.Chromium.XXXXXX`, six `mkstemp` characters and nothing after them.
fn is_mkstemp_scratch_file(path: &str) -> bool {
    path.strip_prefix(BROWSER_SCRATCH_PREFIX)
        .is_some_and(|suffix| {
            suffix.len() == BROWSER_SCRATCH_SUFFIX_LEN
                && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        })
}

/// The URL fetcher's staging directory (six `mkdtemp` characters) holding one file named by a
/// sha256 digest, and no further path component.
fn is_url_fetcher_file(path: &str) -> bool {
    path.strip_prefix(BROWSER_FETCHER_DIR_PREFIX)
        .and_then(|rest| rest.split_once('/'))
        .is_some_and(|(dir, file)| {
            dir.len() == BROWSER_SCRATCH_SUFFIX_LEN
                && dir.bytes().all(|b| b.is_ascii_alphanumeric())
                && file.len() == BROWSER_FETCHER_FILE_LEN
                && file.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        })
}

/// Expected parent processes for commonly-impersonated Windows system processes.
///
/// Returns the allowed parent `comm` values (basename, case-insensitive) for a
/// given process name. An empty slice means "no expectation — any parent is
/// acceptable" (e.g. user-space apps, or processes with legitimately variable
/// parents). Source: Windows process-tree documented in Microsoft documentation +
/// lab observations.
///
/// Note: the `System` pseudo-process (pid=4) is the implicit parent of `smss.exe`
/// at boot — represented here as `"system"`.
#[must_use]
pub(crate) fn expected_parents(comm: &str) -> &'static [&'static str] {
    let name = comm.rsplit('\\').next().unwrap_or(comm);
    match name.to_ascii_lowercase().as_str() {
        // Session Manager → spawned by System at boot only.
        "smss.exe" => &["system"],
        // Client/Server Runtime → spawned by smss.exe.
        "csrss.exe" => &["smss.exe"],
        // Windows Initialization → spawned by smss.exe.
        "wininit.exe" => &["smss.exe"],
        // Windows Logon → spawned by smss.exe (one per session).
        "winlogon.exe" => &["smss.exe"],
        // Service Control Manager and its children.
        "services.exe" => &["wininit.exe"],
        // svchost is exclusively spawned by services.exe (or services.exe via
        // svchost groups — but the direct parent is always services.exe).
        "svchost.exe" => &["services.exe"],
        // Task Host and Task Host Worker.
        "taskhostw.exe" | "taskhost.exe" => &["services.exe", "svchost.exe"],
        // Print Spooler.
        "spoolsv.exe" => &["services.exe"],
        // Local Security Authority Subsystem — spawned by wininit.exe.
        // Key detection value: lsass.exe spawned from anywhere else = credential-theft
        // (T1003, mimikatz injection) — never benign.
        "lsass.exe" => &["wininit.exe"],
        // User Initialization — spawned by winlogon.exe on interactive logon.
        "userinit.exe" => &["winlogon.exe"],
        // Explorer — spawned by userinit.exe (which then exits, leaving explorer
        // as a child of the session's logon process).
        "explorer.exe" => &["userinit.exe"],
        // All other processes: no parent expectation (user apps, services with
        // variable parents, Linux comms).
        _ => &[],
    }
}

/// Whether a parent-keyed exclusion applies, given the process `comm` and its
/// parent `comm` as reported by the sensor.
///
/// Rules:
/// - If `comm` has no parent expectation (`expected_parents` is empty): apply
///   the exclusion regardless of parent.
/// - If the parent is unknown/empty (sensor limitation, ETW race): keep the
///   exclusion — a missing parent is not evidence of masquerade.
/// - Otherwise: the parent's basename must appear in `expected_parents(comm)`.
///
/// Used alongside [`name_exclusion_applies`]: both must return `true` for an
/// exclusion to hold. Either failing alone is enough to trigger the masquerade
/// flag.
#[must_use]
pub fn parent_exclusion_applies(comm: &str, parent_comm: Option<&str>) -> bool {
    let expected = expected_parents(comm);
    if expected.is_empty() {
        return true;
    }
    match parent_comm {
        None | Some("") => true, // sensor limitation — not evidence of masquerade
        Some(parent) => {
            let parent_name = parent.rsplit('\\').next().unwrap_or(parent);
            expected
                .iter()
                .any(|&e| e.eq_ignore_ascii_case(parent_name))
        }
    }
}

/// Per-channel-group enablement for `sensor-windows-eventlog` — #94's
/// "policy-configurable channel allowlist". `sensor-*` crates may depend only
/// on `schema` (`tools/check-deps.py`), so this type cannot be read by the
/// sensor directly: the `agent` binary (unrestricted deps) reads it here and
/// converts it into the sensor's own `EventLogConfig` at construction time
/// (`apps/agent/src/commands/windows.rs`).
///
/// The first struct this crate has ever held (previously pure functions
/// only) — deliberately without a `serde` derive: there is no policy-loading
/// or distribution mechanism anywhere in this workspace yet (`config` covers
/// only local, per-install settings — see its crate doc), so today this is a
/// plain in-code default, not yet the "versioned and signed" document this
/// crate's top-level doc describes. Add serialization when that mechanism
/// exists, rather than speculatively now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EventLogPolicy {
    /// Event 7045 (T1543.003 — service install persistence).
    pub service_installs_enabled: bool,
    /// Event 4698 (T1053.005 — scheduled task persistence).
    pub scheduled_tasks_enabled: bool,
    /// Event 4720 (T1136.001 — local account creation persistence).
    pub account_creations_enabled: bool,
    /// Events 4624/4625/4648/4672 (logon/session, #94).
    pub logon_events_enabled: bool,
}

impl Default for EventLogPolicy {
    /// Every channel group enabled — matches `sensor-windows-eventlog`'s
    /// behavior before this policy existed.
    fn default() -> Self {
        Self {
            service_installs_enabled: true,
            scheduled_tasks_enabled: true,
            account_creations_enabled: true,
            logon_events_enabled: true,
        }
    }
}

/// Enablement for `response`'s automated, verdict-driven actions (issue #25).
/// `response` is base-tier-only (`tools/check-deps.py`: leaf crates depend on
/// `schema`+`policy` alone), so it cannot read a live config/loader either — same
/// posture as [`EventLogPolicy`]: the `agent` binary owns/constructs this at
/// startup and passes it into `response::kill_process_as`/`quarantine_file` on every
/// call, rather than the response crate reaching for global state.
///
/// Defaults to **both disabled** — "policy off = observe-only" is issue #25's own
/// acceptance criterion, and an EDR that starts acting on the endpoint the moment
/// it's compiled in, before an operator opts in, is the wrong default for a kill
/// switch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ResponsePolicy {
    /// Automated process termination on a high-confidence correlated verdict.
    pub kill_enabled: bool,
    /// Automated quarantine of a payload a scan confirms malicious.
    pub quarantine_enabled: bool,
    /// Host isolation, from any trigger. Gates applying an isolation only:
    /// lifting one is never refused.
    pub isolate_enabled: bool,
}

#[cfg(test)]
mod response_policy_tests {
    use super::ResponsePolicy;

    #[test]
    fn default_is_observe_only() {
        let policy = ResponsePolicy::default();
        assert!(!policy.kill_enabled);
        assert!(!policy.quarantine_enabled);
        assert!(!policy.isolate_enabled);
    }
}

#[cfg(test)]
mod eventlog_policy_tests {
    use super::EventLogPolicy;

    #[test]
    fn default_enables_every_channel_group() {
        let policy = EventLogPolicy::default();
        assert!(policy.service_installs_enabled);
        assert!(policy.scheduled_tasks_enabled);
        assert!(policy.account_creations_enabled);
        assert!(policy.logon_events_enabled);
    }
}

#[cfg(test)]
mod login_session_tests {
    use super::is_login_session;

    const SSHD: Option<&str> = Some("/usr/sbin/sshd");

    #[test]
    fn an_sshd_session_execd_by_sshd_holds_a_login() {
        assert!(is_login_session("/usr/lib/ssh/sshd-session", SSHD));
    }

    #[test]
    fn an_sshd_reexecd_by_the_sshd_listener_holds_a_login_before_openssh_9_8() {
        // OpenSSH 9.2 (Debian 12), 2026-11-08 lab run: no `sshd-session`, the
        // listener re-execs `/usr/sbin/sshd -R` per connection.
        assert!(is_login_session("/usr/sbin/sshd", SSHD));
    }

    #[test]
    fn the_sshd_listener_started_by_init_is_not_a_login_session() {
        for init in ["/usr/lib/systemd/systemd", "/sbin/init"] {
            assert!(!is_login_session("/usr/sbin/sshd", Some(init)), "{init}");
        }
    }

    #[test]
    fn sshd_started_from_a_users_shell_is_not_a_login_session() {
        assert!(!is_login_session("/usr/sbin/sshd", Some("/bin/bash")));
        assert!(!is_login_session(
            "/usr/lib/ssh/sshd-session",
            Some("/bin/sh")
        ));
    }

    #[test]
    fn a_login_session_pair_outside_a_system_path_does_not_qualify() {
        // A parent named sshd living in /tmp.
        assert!(!is_login_session("/usr/sbin/sshd", Some("/tmp/sshd")));
        assert!(!is_login_session(
            "/usr/lib/ssh/sshd-session",
            Some("/tmp/sshd")
        ));
        // The image itself outside a system path, under the real listener.
        assert!(!is_login_session("/tmp/sshd", SSHD));
        assert!(!is_login_session("/usr/local/sbin/sshd", SSHD));
        assert!(!is_login_session("/usr/../tmp/sshd", SSHD));
    }

    #[test]
    fn an_unresolved_parent_is_not_a_login_session() {
        assert!(!is_login_session("/usr/sbin/sshd", None));
    }

    #[test]
    fn a_shell_under_sshd_is_not_a_login_session() {
        assert!(!is_login_session("/bin/bash", SSHD));
    }
}

#[cfg(test)]
mod package_manager_tests {
    use super::{
        PluginLocation, argv_names_package_manager_hook, image_is_apt_front_end,
        image_is_apt_method, image_is_os_package_installer, image_is_package_manager,
        package_manager_config_file, package_manager_plugin_locations,
    };

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn an_apt_method_is_recognised_only_under_the_methods_directory() {
        assert!(image_is_apt_method(Some("/usr/lib/apt/methods/gpgv")));
        assert!(!image_is_apt_method(Some("/usr/bin/apt-get")));
        assert!(!image_is_apt_method(Some("/tmp/usr/lib/apt/methods/http")));
    }

    #[test]
    fn a_dpkg_or_rpm_given_a_command_to_run_is_a_hook() {
        for (image, words) in [
            (
                "/usr/bin/dpkg",
                &["--post-invoke=sh -c x", "--configure", "-a"][..],
            ),
            ("/usr/bin/dpkg", &["--pre-invoke", "x", "-i", "a.deb"][..]),
            ("/usr/bin/dpkg", &["--status-logger=x", "-i", "a.deb"][..]),
            ("/usr/bin/rpm", &["--eval", "%(id)"][..]),
            // `--` as the value of `--qf` does not end option parsing in rpm(8).
            ("/usr/bin/rpm", &["--qf", "--", "--eval", "%(id)"][..]),
            (
                "/usr/bin/rpm",
                &["--predefine", "x %(id)", "-q", "bash"][..],
            ),
            ("/usr/bin/rpm", &["--predefine=x %(id)", "-q", "bash"][..]),
            ("/usr/bin/rpm", &["-E", "%(id)"][..]),
            ("/usr/bin/rpm", &["-E%(id)"][..]),
            ("/usr/bin/rpm", &["-vE", "%(id)"][..]),
            ("/usr/bin/rpm", &["-qE", "%(id)"][..]),
            ("/usr/bin/rpm", &["-vD", "x %(id)", "-q", "bash"][..]),
            ("/usr/bin/rpm", &["-D", "x %(id)", "-q", "bash"][..]),
            ("/usr/bin/rpm", &["--rcfile", "/tmp/rc", "-q", "bash"][..]),
            ("/usr/bin/rpm", &["--rcfile=/tmp/rc", "-q", "bash"][..]),
            ("/usr/bin/rpm", &["-qa", "--pipe", "sh"][..]),
            ("/usr/bin/pacman", &["--hookdir", "/tmp/h", "-U", "a"][..]),
            ("/usr/bin/pacman", &["--hookdir=/tmp/h", "-U", "a"][..]),
            ("/usr/bin/pacman", &["--hook=/tmp/h", "-U", "a"][..]),
            ("/usr/bin/pacman", &["--hookd", "/tmp/h", "-U", "a"][..]),
            (
                "/usr/bin/pacman",
                &["--config", "/tmp/p.conf", "-S", "a"][..],
            ),
            ("/usr/bin/pacman", &["--config=/tmp/p.conf", "-S", "a"][..]),
        ] {
            assert!(
                argv_names_package_manager_hook(Some(image), &args(words)),
                "{words:?}"
            );
        }
        for (image, words) in [
            ("/usr/bin/dpkg", &["--configure", "-a"][..]),
            ("/usr/bin/dpkg", &["--force-confdef", "-i", "a.deb"][..]),
            ("/usr/bin/dpkg", &["--post-invokex"][..]),
            ("/usr/bin/rpm", &["-qa"][..]),
            ("/usr/bin/rpm", &["-Uvh", "a.rpm"][..]),
            ("/usr/bin/pacman", &["-Syu"][..]),
            ("/usr/bin/pacman", &["--confirm", "-S", "a"][..]),
            ("/usr/bin/pacman", &["--hookdirx=/tmp/h"][..]),
            ("/usr/bin/apt-get", &["--eval"][..]),
            // rpm's -e (erase) is not -E.
            ("/usr/bin/rpm", &["-e", "bash"][..]),
        ] {
            assert!(
                !argv_names_package_manager_hook(Some(image), &args(words)),
                "{words:?}"
            );
        }
    }

    #[test]
    fn a_dnf_or_yum_pointed_at_a_plugin_directory_is_a_hook() {
        for (image, words) in [
            (
                "/usr/bin/dnf",
                &["--setopt=pluginpath=/tmp/p", "check-update"][..],
            ),
            (
                "/usr/bin/dnf",
                &["--setopt", "pluginpath=/tmp/p", "install", "x"][..],
            ),
            (
                "/usr/bin/dnf",
                &["install", "--setopt=pluginconfpath=/var/tmp/c", "x"][..],
            ),
            (
                "/usr/bin/dnf5",
                &["--setopt=main.pluginpath=/home/u/p", "upgrade"][..],
            ),
            (
                "/usr/bin/yum",
                &["--setopt=PluginPath=/dev/shm/p", "update"][..],
            ),
            (
                "/usr/bin/dnf",
                &["--setopt=pluginpath=/usr/lib/ok,/tmp/p", "up"][..],
            ),
            (
                "/usr/bin/dnf",
                &["--setopt=pluginpath=relative/dir", "up"][..],
            ),
            (
                "/usr/bin/dnf",
                &["--setopt=pluginpath=/opt/vendor-plugins", "up"][..],
            ),
            // Only the exact system directories are the distribution's: a look-alike, a
            // sibling, a `..` out of one, a local prefix and a copy under a home are not.
            (
                "/usr/bin/dnf5",
                &["--setopt=pluginpath=/usr/lib64/dnf5/plugins-evil", "up"][..],
            ),
            (
                "/usr/bin/dnf5",
                &["--setopt=pluginpath=/usr/lib64/dnf5/plugins/../../../../tmp/p"][..],
            ),
            (
                "/usr/bin/dnf5",
                &["--setopt=pluginpath=/usr/local/lib64/dnf5/plugins", "up"][..],
            ),
            (
                "/usr/bin/dnf5",
                &["--setopt=pluginpath=/home/u/usr/lib64/dnf5/plugins", "up"][..],
            ),
            (
                "/usr/bin/dnf5",
                &["--setopt=pluginpath=/usr/lib64/dnf5/plugins//x", "up"][..],
            ),
        ] {
            assert!(
                argv_names_package_manager_hook(Some(image), &args(words)),
                "{image} {words:?}"
            );
        }
        for (image, words) in [
            ("/usr/bin/dnf", &["install", "-y", "bash"][..]),
            (
                "/usr/bin/dnf",
                &["--setopt=keepcache=1", "install", "bash"][..],
            ),
            (
                "/usr/bin/dnf",
                &["--setopt=pluginpath=", "install", "bash"][..],
            ),
            ("/usr/bin/dnf", &["--setopt=pluginpathx=/tmp/p"][..]),
            (
                "/usr/bin/dnf",
                &["--setopt=pluginpath=/etc/dnf/plugins"][..],
            ),
            (
                "/usr/bin/dnf",
                &["--setopt=pluginpath=/usr/lib/python3.14/site-packages/dnf-plugins"][..],
            ),
            (
                "/usr/bin/dnf5",
                &["--setopt=pluginconfpath=/etc/dnf/libdnf5-plugins/"][..],
            ),
            // dnf5's own plugin directories (Fedora 43 live test, 2026-12-21).
            (
                "/usr/bin/dnf5",
                &["--setopt=pluginpath=/usr/lib64/dnf5/plugins", "up"][..],
            ),
            (
                "/usr/bin/dnf5",
                &["--setopt=pluginpath=/usr/lib/dnf5/plugins/", "up"][..],
            ),
            (
                "/usr/bin/dnf5",
                &["--setopt=pluginpath=/usr/lib64/libdnf5/plugins,/usr/lib64/dnf5/plugins"][..],
            ),
            // A build tool's own configuration file is not a plugin directory.
            (
                "/usr/bin/dnf",
                &["-c", "/tmp/mock-dnf.conf", "install", "bash"][..],
            ),
            (
                "/usr/bin/dnf",
                &["--config=/tmp/mock-dnf.conf", "install", "bash"][..],
            ),
            // Not a plugin-loading package manager.
            ("/usr/bin/zypper", &["--setopt=pluginpath=/tmp/p"][..]),
            ("/usr/bin/rpm", &["--setopt=pluginpath=/tmp/p", "-qa"][..]),
        ] {
            assert!(
                !argv_names_package_manager_hook(Some(image), &args(words)),
                "{image} {words:?}"
            );
        }
    }

    #[test]
    fn the_plugin_locations_of_a_command_line_are_listed_one_by_one() {
        let locations = package_manager_plugin_locations(&args(&[
            "--setopt=pluginpath=/etc/dnf/plugins,/tmp/a /home/u/b",
            "--setopt=updates.pluginconfpath=/tmp/c",
            "--setopt=pluginpath=",
        ]));
        let found: Vec<(&str, &str)> = locations
            .iter()
            .map(|l| (l.option, l.directory.as_str()))
            .collect();
        assert_eq!(
            found,
            [
                ("pluginpath", "/tmp/a"),
                ("pluginpath", "/home/u/b"),
                ("pluginconfpath", "/tmp/c"),
            ]
        );
        assert!(locations.iter().all(PluginLocation::is_user_writable));
        assert!(
            !PluginLocation {
                option: "pluginpath",
                directory: "/opt/vendor".into()
            }
            .is_user_writable()
        );
    }

    #[test]
    fn a_dnf_config_file_is_read_in_every_spelling() {
        for words in [
            &["-c", "/tmp/x.conf", "up"][..],
            &["-c/tmp/x.conf", "up"][..],
            &["--config", "/tmp/x.conf", "up"][..],
            &["--config=/tmp/x.conf", "up"][..],
            &["up", "--config=/tmp/x.conf"][..],
        ] {
            assert_eq!(
                package_manager_config_file(&args(words)),
                Some("/tmp/x.conf"),
                "{words:?}"
            );
        }
        for words in [
            &["up", "-C"][..],
            &["--configx=/tmp/x.conf"][..],
            &["-y", "install", "cairo"][..],
            &["-c"][..],
        ] {
            assert_eq!(package_manager_config_file(&args(words)), None, "{words:?}");
        }
    }

    #[test]
    fn only_a_distro_os_package_installer_in_system_bin_qualifies() {
        for image in [
            "/usr/bin/dpkg",
            "/usr/bin/rpm",
            "/usr/bin/dnf",
            "/usr/bin/yum",
            "/usr/bin/zypper",
            "/usr/bin/pacman",
            "/sbin/apk",
            "/bin/rpm",
        ] {
            assert!(image_is_os_package_installer(Some(image)), "{image}");
        }
        for image in [
            // Admin/third-party writable system prefixes must not inherit the exemption.
            "/usr/local/bin/dpkg",
            "/opt/bin/rpm",
            "/usr/share/foo/dpkg",
            "/usr/bin/sub/dpkg",
            "/usr/bin/../local/bin/dpkg",
            // APT front ends and methods run hooks or transport, not package scripts.
            "/usr/bin/apt",
            "/usr/bin/apt-get",
            "/usr/bin/aptitude",
            "/usr/lib/apt/methods/http",
            // Language and third-party managers run arbitrary package-author code.
            "/usr/bin/pip",
            "/usr/bin/pip3",
            "/usr/bin/npm",
            "/usr/bin/snap",
            "/usr/lib/snapd/snapd",
            "/tmp/dpkg",
        ] {
            assert!(!image_is_os_package_installer(Some(image)), "{image}");
        }
    }

    #[test]
    fn only_a_genuine_apt_front_end_is_one() {
        for image in ["/usr/bin/apt", "/usr/bin/apt-get", "/usr/bin/aptitude"] {
            assert!(image_is_apt_front_end(Some(image)), "{image}");
        }
        for image in [
            // dpkg installs; its children are maintainer scripts, not hooks.
            "/usr/bin/dpkg",
            "/usr/bin/apt-key",
            "/usr/lib/apt/methods/http",
            "/usr/bin/dnf",
            // A masquerade is not a package manager at all.
            "/tmp/apt-get",
            "/usr/../tmp/apt",
        ] {
            assert!(!image_is_apt_front_end(Some(image)), "{image}");
        }
        assert!(!image_is_apt_front_end(None));
    }

    #[test]
    fn a_package_manager_at_a_trusted_system_path_is_recognised() {
        for image in [
            // Linux distro managers and apt's own helpers.
            "/usr/bin/apt",
            "/usr/bin/apt-get",
            "/usr/bin/apt-key",
            "/usr/bin/dpkg",
            "/usr/bin/dnf",
            "/sbin/apk",
            "/usr/bin/snap",
            // apt's transport/verification back ends.
            "/usr/lib/apt/methods/https",
            "/usr/lib/apt/methods/gpgv",
            // Language managers shipping as a trusted-path wrapper.
            "/usr/bin/pip3",
            "/usr/bin/npm",
            // Windows: winget under its WindowsApps package directory, msiexec in System32.
            r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.22.0_x64__8wekyb3d8bbwe\winget.exe",
            r"C:\Windows\System32\msiexec.exe",
        ] {
            assert!(image_is_package_manager(Some(image)), "{image}");
        }
    }

    #[test]
    fn a_renamed_copy_in_a_writable_location_is_not_recognised() {
        for image in [
            // A package-manager name outside the system directories: a masquerade.
            "/tmp/dpkg",
            "/home/bob/apt-get",
            "/home/bob/.local/bin/pip3",
            // A `..` escape of the trusted prefix cannot borrow its trust.
            "/usr/../tmp/dpkg",
            // winget renamed into a writable subtree of C:\Windows.
            r"C:\Windows\Temp\winget.exe",
            // A real system binary that is not a package manager.
            "/usr/bin/base64",
            "/bin/sh",
            "/usr/bin/node",
            "/usr/bin/python3",
            // The methods directory name must be the real one, not a near miss.
            "/usr/lib/apt/method/store",
        ] {
            assert!(!image_is_package_manager(Some(image)), "{image}");
        }
    }

    #[test]
    fn an_unknown_image_is_not_a_package_manager() {
        // Positive evidence only: a sensor limitation must not buy a kill refusal (the
        // opposite posture to `name_exclusion_applies`).
        assert!(!image_is_package_manager(None));
        assert!(!image_is_package_manager(Some("")));
    }

    #[test]
    fn the_match_is_case_insensitive_on_the_basename() {
        assert!(image_is_package_manager(Some(
            r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.22.0_x64__8wekyb3d8bbwe\WinGet.exe"
        )));
    }
}

#[cfg(test)]
mod exec_package_manager_tests {
    use super::exec_is_package_manager;

    fn argv(parts: &[&str]) -> Vec<String> {
        parts.iter().map(|part| (*part).to_owned()).collect()
    }

    #[test]
    fn a_direct_package_manager_image_is_recognised_whatever_the_argv() {
        assert!(exec_is_package_manager(
            Some("/usr/bin/apt-get"),
            &argv(&["apt-get", "install", "cowsay"])
        ));
        assert!(exec_is_package_manager(
            Some("/usr/bin/npm"),
            &argv(&["npm"])
        ));
    }

    #[test]
    fn node_running_the_npm_wrapper_is_recognised() {
        // `npm`'s `/usr/bin/npm` shebang re-execs `/usr/bin/node /usr/bin/npm …` in place
        // (debian12, 2026-12-01). The image is the generic interpreter; the script argument
        // is the package manager.
        assert!(exec_is_package_manager(
            Some("/usr/bin/node"),
            &argv(&["node", "/usr/bin/npm", "install", "isarray"])
        ));
    }

    #[test]
    fn node_running_a_non_package_manager_script_is_not_recognised() {
        // A payload script, even with a package-manager path appended as a later argument:
        // only the script argument (the first non-option) counts.
        assert!(!exec_is_package_manager(
            Some("/usr/bin/node"),
            &argv(&["node", "/tmp/evil.js"])
        ));
        assert!(!exec_is_package_manager(
            Some("/usr/bin/node"),
            &argv(&["node", "/tmp/evil.js", "/usr/bin/npm"])
        ));
    }

    #[test]
    fn python_running_pip_as_a_module_is_recognised() {
        assert!(exec_is_package_manager(
            Some("/usr/bin/python3"),
            &argv(&["python3", "-m", "pip", "install", "six"])
        ));
        assert!(exec_is_package_manager(
            Some("/usr/bin/python3.11"),
            &argv(&["python3.11", "-mpip", "list"])
        ));
    }

    #[test]
    fn python_running_a_script_is_not_recognised() {
        assert!(!exec_is_package_manager(
            Some("/usr/bin/python3"),
            &argv(&["python3", "/tmp/evil.py"])
        ));
        // `-m` of another module is not pip.
        assert!(!exec_is_package_manager(
            Some("/usr/bin/python3"),
            &argv(&["python3", "-m", "http.server"])
        ));
    }

    #[test]
    fn an_interpreter_outside_a_trusted_path_is_never_recognised() {
        // The anti-spoof boundary: a renamed interpreter, or a virtualenv python under $HOME
        // that was not resolved to the interpreter it links to (`ExecEvent::image_realpath`,
        // #453), is not shielded however first-party the argv looks.
        assert!(!exec_is_package_manager(
            Some("/tmp/node"),
            &argv(&["node", "/usr/bin/npm", "install"])
        ));
        assert!(!exec_is_package_manager(
            Some("/home/bob/venv/bin/python"),
            &argv(&["python", "-m", "pip", "install", "six"])
        ));
    }

    #[test]
    fn a_plain_interpreter_without_a_first_party_module_is_not_recognised() {
        // A normal node or python process (not a package manager) is never shielded.
        assert!(!exec_is_package_manager(
            Some("/usr/bin/node"),
            &argv(&["node", "server.js"])
        ));
        assert!(!exec_is_package_manager(
            Some("/usr/bin/python3"),
            &argv(&["python3"])
        ));
    }
}

#[cfg(test)]
mod exclusion_tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use super::*;

    #[test]
    fn only_the_unspecified_address_on_the_probe_port_is_the_probe() {
        for unspecified in [
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ] {
            assert!(is_address_selection_probe(unspecified, 65535));
            assert!(!is_address_selection_probe(unspecified, 4444));
        }
        // A real peer or loopback on the probe port is not the probe.
        assert!(!is_address_selection_probe(
            IpAddr::V4(Ipv4Addr::new(1, 2, 3, 4)),
            65535
        ));
        assert!(!is_address_selection_probe(
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            65535
        ));
    }

    #[test]
    fn system_locations_are_trusted() {
        assert!(is_trusted_system_path("C:\\Windows\\System32\\svchost.exe"));
        assert!(is_trusted_system_path(
            "C:\\Program Files\\Google\\Chrome\\chrome.exe"
        ));
        assert!(is_trusted_system_path("/usr/bin/curl"));
    }

    #[test]
    fn a_defender_platform_release_is_trusted_and_nothing_else_under_programdata_is() {
        assert!(is_trusted_system_path(
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpCmdRun.exe"
        ));
        for elsewhere in [
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\MpCmdRun.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\..\..\evil\MpCmdRun.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\staging\MpCmdRun.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\MpCmdRun.exe",
            r"C:\ProgramData\evil\MpCmdRun.exe",
        ] {
            assert!(!is_trusted_system_path(elsewhere), "{elsewhere}");
        }
    }

    #[test]
    fn masquerade_locations_are_not() {
        assert!(!is_trusted_system_path(
            "C:\\Users\\bob\\Downloads\\svchost.exe"
        ));
        assert!(!is_trusted_system_path("C:\\Windows\\Temp\\chrome.exe"));
        assert!(!is_trusted_system_path("/tmp/svchost.exe"));
        assert!(!is_trusted_system_path("/home/bob/chrome"));
    }

    #[test]
    fn unknown_path_keeps_the_exclusion() {
        assert!(name_exclusion_applies(None));
        assert!(name_exclusion_applies(Some("")));
        assert!(!name_exclusion_applies(Some("/tmp/svchost.exe")));
    }

    // ── parent_exclusion_applies ──────────────────────────────────────────

    #[test]
    fn svchost_from_services_is_legitimate() {
        assert!(parent_exclusion_applies(
            "svchost.exe",
            Some("services.exe")
        ));
    }

    #[test]
    fn svchost_from_cmd_is_masquerade() {
        assert!(!parent_exclusion_applies("svchost.exe", Some("cmd.exe")));
    }

    #[test]
    fn svchost_from_powershell_is_masquerade() {
        assert!(!parent_exclusion_applies(
            "svchost.exe",
            Some("powershell.exe")
        ));
    }

    #[test]
    fn lsass_from_wininit_is_legitimate() {
        assert!(parent_exclusion_applies("lsass.exe", Some("wininit.exe")));
    }

    #[test]
    fn lsass_from_cmd_is_masquerade() {
        // Classic mimikatz / credential-theft injection scenario.
        assert!(!parent_exclusion_applies("lsass.exe", Some("cmd.exe")));
    }

    #[test]
    fn unknown_parent_keeps_exclusion() {
        // Sensor limitation (ETW race) — not evidence of masquerade.
        assert!(parent_exclusion_applies("svchost.exe", None));
        assert!(parent_exclusion_applies("svchost.exe", Some("")));
    }

    #[test]
    fn process_with_no_expectation_allows_any_parent() {
        // chrome.exe can be spawned by explorer, another chrome, etc.
        assert!(parent_exclusion_applies("chrome.exe", Some("cmd.exe")));
        assert!(parent_exclusion_applies("chrome.exe", None));
    }

    #[test]
    fn parent_check_is_case_insensitive() {
        assert!(parent_exclusion_applies(
            "SVCHOST.EXE",
            Some("SERVICES.EXE")
        ));
        assert!(!parent_exclusion_applies("svchost.exe", Some("CMD.EXE")));
    }

    #[test]
    fn full_path_in_parent_comm_is_handled() {
        // ETW sometimes reports the full path rather than the basename.
        assert!(parent_exclusion_applies(
            "svchost.exe",
            Some("C:\\Windows\\System32\\services.exe")
        ));
    }

    // ── service_main_path_is_trusted ──────────────────────────────────────

    /// The kill-shield decision as a table: one row per way a path can be refused or
    /// accepted, so a refactor of the function keeps every branch (agent#165). `true` means
    /// the image may be shielded from a kill on a Bayesian crossing alone.
    #[test]
    fn service_main_path_decision_table() {
        let table: &[(&str, bool, &str)] = &[
            // A system service's own binary.
            ("/usr/sbin/NetworkManager", true, "a package daemon"),
            ("/usr/lib/systemd/systemd-logind", true, "under /usr/lib"),
            ("/lib/systemd/systemd-journald", true, "under /lib"),
            ("/sbin/init", true, "under /sbin"),
            (
                "C:\\Windows\\System32\\svchost.exe",
                true,
                "windows system dir",
            ),
            // Not a trusted system location at all.
            ("/tmp/payload", false, "not a system path"),
            ("/home/bob/daemon", false, "a home directory"),
            ("C:\\Users\\bob\\svchost.exe", false, "a user profile"),
            ("C:\\Windows\\Temp\\x.exe", false, "a windows temp dir"),
            // A system prefix reached through `..`, in either separator.
            ("/usr/../tmp/payload", false, "dot-dot escapes the prefix"),
            ("/usr/bin/../../tmp/x", false, "dot-dot further down"),
            (
                "C:\\Windows\\..\\Users\\x.exe",
                false,
                "dot-dot with backslashes",
            ),
            // Trusted for a masquerade check, not for a kill shield.
            (
                "/opt/vendor/bin/agentd",
                false,
                "/opt hosts third-party software",
            ),
            (
                "/usr/local/bin/agentd",
                false,
                "/usr/local is admin-installed",
            ),
            ("/OPT/vendor/agentd", false, "the prefix test ignores case"),
            // Shells and interpreters: the unit's image is not the service.
            ("/usr/bin/sh", false, "exact: sh"),
            ("/bin/bash", false, "exact: bash"),
            ("/usr/bin/env", false, "exact: env"),
            ("/usr/bin/nodejs", false, "exact: nodejs"),
            ("/usr/bin/pwsh", false, "exact: pwsh"),
            ("/usr/bin/python3", false, "family: python3"),
            ("/usr/bin/python3.11", false, "family with a version"),
            ("/usr/bin/perl5.36.0", false, "family with a long version"),
            ("/usr/bin/lua5.4", false, "family: lua5.4"),
            ("/usr/bin/php-cgi8.4", false, "family: php-cgi8.4"),
            ("/usr/bin/pypy3", false, "family: pypy3"),
            ("/usr/bin/python", false, "a bare family name"),
            ("/USR/BIN/PYTHON3", false, "the name test ignores case"),
            (
                "C:\\Program Files\\PowerShell\\pwsh",
                false,
                "name after a backslash",
            ),
            // A binary that merely shares a family prefix is a real daemon.
            ("/usr/sbin/php-fpm8.4", true, "php-fpm is not php-cgi"),
            ("/usr/sbin/nodm", true, "nodm is not node"),
            ("/usr/bin/javac", true, "javac is not java"),
            ("/usr/sbin/pythond", true, "a letter after the family name"),
        ];
        for (path, shielded, why) in table {
            assert_eq!(
                service_main_path_is_trusted(path),
                *shielded,
                "{path}: {why}"
            );
        }
    }
}

#[cfg(test)]
mod browser_scratch_tests {
    use super::{is_browser_scratch_file, is_trusted_browser_image};

    #[test]
    fn the_captured_chromium_image_is_trusted_at_its_exact_path_only() {
        assert!(is_trusted_browser_image(
            "/usr/lib64/chromium-browser/chromium-browser"
        ));
        for image in [
            "/usr/bin/chromium-browser",
            "/tmp/chromium-browser",
            "/home/alice/chromium-browser",
            "/tmp/usr/lib64/chromium-browser/chromium-browser",
            "/usr/lib64/chromium-browser/chromium-browser2",
            "/usr/lib64/chromium-browser/chrome_crashpad_handler",
            "/usr/bin/python3",
            "",
        ] {
            assert!(!is_trusted_browser_image(image), "{image}");
        }
    }

    #[test]
    fn the_browsers_own_mkstemp_names_are_scratch_files() {
        // Names read from the events of a headless render, Rocky 9.7, 2026-12-04.
        for path in [
            "/tmp/.org.chromium.Chromium.txt6uD",
            "/tmp/.org.chromium.Chromium.JDwRkn",
            "/tmp/.org.chromium.Chromium.WZHgG0",
        ] {
            assert!(is_browser_scratch_file(path), "{path}");
        }
    }

    #[test]
    fn the_url_fetchers_staged_file_is_a_scratch_file() {
        // Read from the events of a headless render, Rocky 9.7, 2026-12-07.
        assert!(is_browser_scratch_file(
            "/tmp/org.chromium.Chromium.chromium_chrome_url_fetcher_.OOgjf1/\
             8fb065ab808a77986239e3fd1fe01b7d86ffc5bc225b37b494a8a386f97f99de"
        ));
    }

    #[test]
    fn near_misses_of_the_url_fetchers_file_are_not_scratch_files() {
        const DIGEST: &str = "8fb065ab808a77986239e3fd1fe01b7d86ffc5bc225b37b494a8a386f97f99de";
        const DIR: &str = "org.chromium.Chromium.chromium_chrome_url_fetcher_";
        for path in [
            // The directory name is exactly six characters.
            format!("/tmp/{DIR}./{DIGEST}"),
            format!("/tmp/{DIR}.OOgjf/{DIGEST}"),
            format!("/tmp/{DIR}.OOgjf12/{DIGEST}"),
            format!("/tmp/{DIR}.OO/jf1/{DIGEST}"),
            // The file is a sha256 digest in lowercase hex: nothing shorter, longer, or named.
            format!("/tmp/{DIR}.OOgjf1/{}", &DIGEST[1..]),
            format!("/tmp/{DIR}.OOgjf1/{DIGEST}0"),
            format!("/tmp/{DIR}.OOgjf1/{}", DIGEST.to_uppercase()),
            format!("/tmp/{DIR}.OOgjf1/{}g", &DIGEST[1..]),
            format!("/tmp/{DIR}.OOgjf1/payload.sh"),
            format!("/tmp/{DIR}.OOgjf1/"),
            // Nothing deeper than the one file.
            format!("/tmp/{DIR}.OOgjf1/{DIGEST}/x"),
            format!("/tmp/{DIR}.OOgjf1/sub/{DIGEST}"),
            // Exactly that place, that name.
            format!("/var/tmp/{DIR}.OOgjf1/{DIGEST}"),
            format!("/dev/shm/{DIR}.OOgjf1/{DIGEST}"),
            format!("/tmp/sub/{DIR}.OOgjf1/{DIGEST}"),
            format!("/tmp/.{DIR}.OOgjf1/{DIGEST}"),
            format!("/tmp/org.chromium.chromium.chromium_chrome_url_fetcher_.OOgjf1/{DIGEST}"),
            format!("/tmp/{DIR}_x.OOgjf1/{DIGEST}"),
        ] {
            assert!(!is_browser_scratch_file(&path), "{path}");
        }
    }

    #[test]
    fn anything_else_under_tmp_is_not_a_scratch_file() {
        for path in [
            // The suffix is exactly the six characters mkstemp fills in.
            "/tmp/.org.chromium.Chromium.",
            "/tmp/.org.chromium.Chromium.abc",
            "/tmp/.org.chromium.Chromium.abcdefg",
            "/tmp/.org.chromium.Chromium.abc.sh",
            "/tmp/.org.chromium.Chromium.ab/cd",
            "/tmp/.org.chromium.Chromium.ab.exe",
            // Directly under /tmp, hidden, that exact prefix.
            "/tmp/sub/.org.chromium.Chromium.txt6uD",
            "/var/tmp/.org.chromium.Chromium.txt6uD",
            "/dev/shm/.org.chromium.Chromium.txt6uD",
            "/tmp/org.chromium.Chromium.txt6uD",
            "/tmp/.org.chromium.chromium.txt6uD",
            "/tmp/.com.google.Chrome.txt6uD",
            "/tmp/payload",
            "",
        ] {
            assert!(!is_browser_scratch_file(path), "{path}");
        }
    }
}
