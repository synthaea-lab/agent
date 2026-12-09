//! Registry autostart locations, over the ETW sensor's [`schema::RegistrySetEvent`]: a value
//! written where Windows reads a program to start, at logon or in place of another program.
//!
//! - RUN-KEY (T1547.001): any value under a `Run` or `RunOnce` key. Windows starts every value
//!   of these keys at logon (`RunOnce`: once, then deletes it): the most common persistence on
//!   Windows.
//! - WINLOGON-HELPER (T1547.004): the `Shell` or `Userinit` value of a `Winlogon` key, the
//!   programs Winlogon starts for every logon, or a value of a legacy `Winlogon\Notify` package.
//! - IFEO-DEBUGGER: the `Debugger` value of an Image File Execution Options entry, which
//!   Windows starts in place of the program the entry names, and the `MonitorProcess` value of a
//!   `SilentProcessExit` entry, started when that program exits (T1546.012). A `Debugger` set
//!   on an accessibility program reachable from the logon screen (`sethc.exe`, `utilman.exe`)
//!   is the sticky-keys backdoor, a SYSTEM shell before any logon: T1546.008, High.
//! - The other values Windows reads a program or DLL from, each with its own technique (see
//!   [`AUTOSTART_LOCATIONS`]): Session Manager `BootExecute`, `AppInit_DLLs`, `AppCertDlls`, the
//!   LSA authentication, security and notification packages (DLLs LSASS loads: High), netsh
//!   helpers, the user's screensaver, an Active Setup `StubPath`, a print port monitor's
//!   `Driver` and a `W32Time` provider's `DllName`.
//!
//! The key is read from its last components, whatever its hive and form: `HKLM\...`,
//! `HKU\<sid>\...`, the 32-bit view under `Wow6432Node`, and an unresolved key's relative name
//! (a key opened below a root the sensor never saw opened) all end the same way. Windows 11
//! 26300 delivers no value data, so the alert names the key, the value and the writer, never
//! the command the value starts.
//!
//! No writer is left out, by image or by path. Measured on the Windows 11 lab (build 26200):
//! 200 scenario runs, the benign corpus included, held 25 089 registry writes and not one under
//! a `Run` or `RunOnce` key but those of `registry-run-key` (2026-12-07); 297 runs (33 881
//! writes, 2026-12-09) held none at any other location. The measurements are in
//! `docs/detection/registry-autostart.md` (umbrella). Installers and updaters
//! that register themselves (`OneDrive`, Teams) do write here on real hosts; their writes are
//! the same act as an attacker's, so they are reported and left to the analyst, not hidden
//! behind an install path a payload could also be copied to.

use schema::{RegistryKey, RegistrySetEvent, detection::Severity};

use crate::Alert;

/// Named constants: `tools/attack-coverage.py` reads a technique from a string constant.
const RUN_KEY_TECHNIQUE: &str = "T1547.001";
const WINLOGON_HELPER_TECHNIQUE: &str = "T1547.004";
const IFEO_INJECTION_TECHNIQUE: &str = "T1546.012";
const ACCESSIBILITY_FEATURES_TECHNIQUE: &str = "T1546.008";
const APPINIT_DLLS_TECHNIQUE: &str = "T1546.010";
const APPCERT_DLLS_TECHNIQUE: &str = "T1546.009";
const AUTHENTICATION_PACKAGE_TECHNIQUE: &str = "T1547.002";
const SECURITY_SUPPORT_PROVIDER_TECHNIQUE: &str = "T1547.005";
const PASSWORD_FILTER_TECHNIQUE: &str = "T1556.002";
const NETSH_HELPER_TECHNIQUE: &str = "T1546.007";
const SCREENSAVER_TECHNIQUE: &str = "T1546.002";
const ACTIVE_SETUP_TECHNIQUE: &str = "T1547.014";
const PORT_MONITOR_TECHNIQUE: &str = "T1547.010";
const TIME_PROVIDER_TECHNIQUE: &str = "T1547.003";

/// One alert per (writer pid, process generation, key and value) per window: a writer that
/// sets the same value again and again (an updater's loop) is one finding.
pub(crate) const AUTOSTART_ALERT_WINDOW_NS: u64 = 300_000_000_000; // 5 min

/// A key component that matches any one component (an IFEO entry's program name).
const ANY: &str = "*";
/// A key component that matches one of [`LOGON_SCREEN_ACCESSIBILITY_PROGRAMS`].
const ACCESSIBILITY_PROGRAM: &str = "<accessibility program>";

/// A place in the registry where a value names a program Windows starts.
struct AutostartLocation {
    /// The key's last components, lowercase; [`ANY`] matches any one component.
    key_ending: &'static [&'static str],
    /// The value names that start something, lowercase; empty when every value does.
    value_names: &'static [&'static str],
    technique: &'static str,
    severity: Severity,
    /// What the value is, for the alert's message.
    kind: &'static str,
}

/// The programs Windows runs from the logon screen's accessibility menu and shortcuts, as
/// SYSTEM, before anyone logs on: an IFEO `Debugger` on one of them is a logon-screen backdoor.
const LOGON_SCREEN_ACCESSIBILITY_PROGRAMS: &[&str] = &[
    "sethc.exe",
    "utilman.exe",
    "osk.exe",
    "magnify.exe",
    "narrator.exe",
    "displayswitch.exe",
    "atbroker.exe",
];

/// The last component of an Image File Execution Options entry's key, lowercase.
const IFEO_KEY: &str = "image file execution options";

const AUTOSTART_LOCATIONS: &[AutostartLocation] = &[
    AutostartLocation {
        key_ending: &["currentversion", "run"],
        value_names: &[],
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
    },
    AutostartLocation {
        key_ending: &["currentversion", "runonce"],
        value_names: &[],
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
    },
    // A `RunOnceEx` entry's values sit one subkey below it; a value directly under
    // `RunOnceEx`, its `Flags` or `Title`, starts nothing.
    AutostartLocation {
        key_ending: &["currentversion", "runonceex", ANY],
        value_names: &[],
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
    },
    AutostartLocation {
        key_ending: &["currentversion", "runservices"],
        value_names: &[],
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
    },
    AutostartLocation {
        key_ending: &["currentversion", "runservicesonce"],
        value_names: &[],
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
    },
    AutostartLocation {
        key_ending: &["policies", "explorer", "run"],
        value_names: &[],
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
    },
    AutostartLocation {
        key_ending: &["windows nt", "currentversion", "winlogon"],
        value_names: &["shell", "userinit"],
        technique: WINLOGON_HELPER_TECHNIQUE,
        severity: Severity::Medium,
        kind: "Winlogon logon program",
    },
    AutostartLocation {
        key_ending: &["currentversion", "winlogon", "notify", ANY],
        value_names: &[],
        technique: WINLOGON_HELPER_TECHNIQUE,
        severity: Severity::Medium,
        kind: "Winlogon notification package",
    },
    // Ahead of the generic IFEO entry: the first match wins.
    AutostartLocation {
        key_ending: &[IFEO_KEY, ACCESSIBILITY_PROGRAM],
        value_names: &["debugger"],
        technique: ACCESSIBILITY_FEATURES_TECHNIQUE,
        severity: Severity::High,
        kind: "logon-screen accessibility debugger",
    },
    AutostartLocation {
        key_ending: &[IFEO_KEY, ANY],
        value_names: &["debugger"],
        technique: IFEO_INJECTION_TECHNIQUE,
        severity: Severity::Medium,
        kind: "image file execution debugger",
    },
    AutostartLocation {
        key_ending: &["currentversion", "silentprocessexit", ANY],
        value_names: &["monitorprocess"],
        technique: IFEO_INJECTION_TECHNIQUE,
        severity: Severity::Medium,
        kind: "silent process exit monitor",
    },
    // The native programs smss.exe runs before Windows starts (`autocheck autochk *`).
    AutostartLocation {
        key_ending: &["control", "session manager"],
        value_names: &["bootexecute"],
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "boot-time native program",
    },
    // DLLs every process loading user32.dll loads (Secure Boot hosts ignore them).
    AutostartLocation {
        key_ending: &["windows nt", "currentversion", "windows"],
        value_names: &["appinit_dlls", "loadappinit_dlls"],
        technique: APPINIT_DLLS_TECHNIQUE,
        severity: Severity::Medium,
        kind: "AppInit DLL",
    },
    // DLLs every process calling CreateProcess loads.
    AutostartLocation {
        key_ending: &["session manager", "appcertdlls"],
        value_names: &[],
        technique: APPCERT_DLLS_TECHNIQUE,
        severity: Severity::Medium,
        kind: "AppCert DLL",
    },
    // The LSA packages are DLLs LSASS loads at boot, as SYSTEM, with every logon's
    // credentials in reach (a password filter sees every new password in clear): High.
    AutostartLocation {
        key_ending: &["control", "lsa"],
        value_names: &["authentication packages"],
        technique: AUTHENTICATION_PACKAGE_TECHNIQUE,
        severity: Severity::High,
        kind: "LSA authentication package",
    },
    AutostartLocation {
        key_ending: &["control", "lsa"],
        value_names: &["security packages"],
        technique: SECURITY_SUPPORT_PROVIDER_TECHNIQUE,
        severity: Severity::High,
        kind: "LSA security package",
    },
    AutostartLocation {
        key_ending: &["control", "lsa", "osconfig"],
        value_names: &["security packages"],
        technique: SECURITY_SUPPORT_PROVIDER_TECHNIQUE,
        severity: Severity::High,
        kind: "LSA security package",
    },
    AutostartLocation {
        key_ending: &["control", "lsa"],
        value_names: &["notification packages"],
        technique: PASSWORD_FILTER_TECHNIQUE,
        severity: Severity::High,
        kind: "LSA password filter",
    },
    // A DLL netsh.exe loads every time it runs.
    AutostartLocation {
        key_ending: &["microsoft", "netsh"],
        value_names: &[],
        technique: NETSH_HELPER_TECHNIQUE,
        severity: Severity::Medium,
        kind: "netsh helper DLL",
    },
    AutostartLocation {
        key_ending: &["control panel", "desktop"],
        value_names: &["scrnsave.exe"],
        technique: SCREENSAVER_TECHNIQUE,
        severity: Severity::Medium,
        kind: "screensaver",
    },
    // A component's `StubPath` runs at the next logon of every user who has not run it yet.
    AutostartLocation {
        key_ending: &["active setup", "installed components", ANY],
        value_names: &["stubpath"],
        technique: ACTIVE_SETUP_TECHNIQUE,
        severity: Severity::Medium,
        kind: "Active Setup stub",
    },
    // A port monitor's DLL is loaded by the spooler, as SYSTEM, at every boot.
    AutostartLocation {
        key_ending: &["control", "print", "monitors", ANY],
        value_names: &["driver"],
        technique: PORT_MONITOR_TECHNIQUE,
        severity: Severity::Medium,
        kind: "print port monitor",
    },
    // A time provider's DLL is loaded by the W32Time service, as LocalService, at its start.
    AutostartLocation {
        key_ending: &["w32time", "timeproviders", ANY],
        value_names: &["dllname"],
        technique: TIME_PROVIDER_TECHNIQUE,
        severity: Severity::Medium,
        kind: "time provider",
    },
];

/// A write under a registry autostart location: what RUN-KEY, WINLOGON-HELPER and
/// IFEO-DEBUGGER deduplicate and report.
pub(crate) struct AutostartWrite<'event> {
    event: &'event RegistrySetEvent,
    location: &'static AutostartLocation,
}

impl AutostartWrite<'_> {
    /// The key and value the alert is deduplicated on, lowercase as the registry compares them.
    pub(crate) fn deduplication_key(&self) -> String {
        format!(
            r"{}\{}",
            known_key_name(&self.event.key),
            self.event.value_name
        )
        .to_ascii_lowercase()
    }

    /// The alert, before deduplication. `writer_image` is the writer's exec-time full image,
    /// when known.
    pub(crate) fn alert(&self, writer_image: Option<&str>) -> Alert {
        let event = self.event;
        let value = if event.value_name.is_empty() {
            "(Default)"
        } else {
            &event.value_name
        };
        Alert {
            technique: self.location.technique,
            severity: self.location.severity,
            message: format!(
                "pid={} comm={} image={}: set {} value {value} under {}",
                event.meta.pid,
                event.meta.comm,
                writer_image.unwrap_or("unknown"),
                self.location.kind,
                known_key_name(&event.key),
            ),
        }
    }
}

/// The autostart location `event` writes to, `None` when its value starts nothing.
pub(crate) fn autostart_write(event: &RegistrySetEvent) -> Option<AutostartWrite<'_>> {
    let components = lowercase_components(known_key_name(&event.key));
    let value_name = event.value_name.to_ascii_lowercase();
    AUTOSTART_LOCATIONS
        .iter()
        .find(|location| location.matches(&components, &value_name))
        .map(|location| AutostartWrite { event, location })
}

impl AutostartLocation {
    fn matches(&self, key_components: &[String], value_name: &str) -> bool {
        ends_with(key_components, self.key_ending)
            && (self.value_names.is_empty() || self.value_names.contains(&value_name))
    }
}

/// The name a write's key is known by: the full path, or the part below an unknown root.
fn known_key_name(key: &RegistryKey) -> &str {
    match key {
        RegistryKey::Resolved { path } => path,
        RegistryKey::Unresolved { relative_name } => relative_name,
    }
}

fn lowercase_components(key_name: &str) -> Vec<String> {
    key_name
        .split('\\')
        .filter(|component| !component.is_empty())
        .map(str::to_ascii_lowercase)
        .collect()
}

/// Whether `components` ends with `ending`, read component by component.
fn ends_with(components: &[String], ending: &[&str]) -> bool {
    components.len() >= ending.len()
        && components[components.len() - ending.len()..]
            .iter()
            .zip(ending)
            .all(|(component, want)| component_matches(component, want))
}

/// Whether `component` is `want`, or one of the components [`ANY`] or
/// [`ACCESSIBILITY_PROGRAM`] stands for.
fn component_matches(component: &str, want: &str) -> bool {
    match want {
        ANY => true,
        ACCESSIBILITY_PROGRAM => LOGON_SCREEN_ACCESSIBILITY_PROGRAMS.contains(&component),
        _ => component == want,
    }
}
