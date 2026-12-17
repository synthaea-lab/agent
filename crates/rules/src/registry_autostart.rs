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
//!   `Driver` and a `W32Time` provider's `DllName`, the user's logon script
//!   (`UserInitMprLogonScript`, T1037.001), a print processor's `Driver` (T1547.012), an installed
//!   or per-program shim database (T1546.011), and a Startup folder redirected under
//!   `User Shell Folders` (T1547.001).
//! - SERVICE-REGISTRY (T1574.011): a service's `ImagePath`, `FailureCommand` or `ServiceDll`
//!   written straight into its key. The SCM starts that program or loads that DLL as the
//!   service's account, SYSTEM for most, and a write that goes around the SCM leaves no
//!   service-change event (7045 reports a new service only).
//! - COM-HIJACK (T1546.015): a COM class's server (`InprocServer32`, `InprocHandler32`,
//!   `LocalServer32`) or `TreatAs` redirection registered in a user's own classes. COM reads
//!   the user's classes before the machine's, so a class registered there, with no elevation,
//!   is loaded in place of the machine's into every process of that user that creates it.
//! - FILE-ASSOCIATION (T1546.001): the command a verb of a file type or program identifier runs
//!   (`<type>\shell\<verb>\command`, its default value or `DelegateExecute`) registered in a
//!   user's own classes. Explorer reads the user's classes first, so opening a file of that type
//!   starts the user's command instead of the machine's, with no elevation.
//!
//! The key is read from its last components, whatever its hive and form: `HKLM\...`,
//! `HKU\<sid>\...`, the 32-bit view under `Wow6432Node`, and an unresolved key's relative name
//! (a key opened below a root the sensor never saw opened) all end the same way. Windows 11
//! 26300 delivers no value data, so the alert names the key, the value and the writer, never
//! the command the value starts. COM classes and file associations are the exception: there the
//! hive is the signal. The machine's classes (`HKLM\SOFTWARE\Classes`) are where every installer
//! registers its servers and file types, and writing them needs the elevation that opens every
//! other location here, so only a user's classes (`HKU\<sid>_Classes`,
//! `HKU\<sid>\Software\Classes`) are read; an unresolved key names no hive, so it is never
//! taken for a user's class.
//!
//! No writer is left out, by image or by path, but one: Windows servicing. Measured on the
//! Windows 11 lab (build 26200): 200 scenario runs, the benign corpus included, held 25 089
//! registry writes and not one under a `Run` or `RunOnce` key but those of `registry-run-key`
//! (2026-12-07); 297 runs (33 881 writes, 2026-12-09) held none at any other location, 464 runs
//! (44 762 writes, 2026-12-14) none at the logon script, print processor, shim or Startup
//! folder locations (`winget` sets the user's `Environment\Path`, a value that starts nothing),
//! and 492 runs (46 084 writes, 2026-12-16) no service `ImagePath`, `FailureCommand` or
//! `ServiceDll` written around the SCM; 537 runs (54 136 writes, 2026-12-17) no verb command in a
//! user's classes (Defender's `SecurityHealthService.exe` sets one in the machine's). The
//! servicing stack's `TiWorker.exe` writes a component's service values straight into its key,
//! `ImagePath` and `ServiceDll` included (an optional feature enabled, 2026-12-16), as every
//! cumulative update does on every host:
//! at a service location, a write by it, from its own `WinSxS` directory, is left out. The
//! measurements are in `docs/detection/registry-autostart.md` (umbrella). Installers and
//! updaters that register themselves (`OneDrive`, Teams) do write here on real hosts; their
//! writes are the same act as an attacker's, so they are reported and left to the analyst, not
//! hidden behind an install path a payload could also be copied to.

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
const COM_HIJACKING_TECHNIQUE: &str = "T1546.015";
const LOGON_SCRIPT_TECHNIQUE: &str = "T1037.001";
const PRINT_PROCESSOR_TECHNIQUE: &str = "T1547.012";
const APPLICATION_SHIMMING_TECHNIQUE: &str = "T1546.011";
const SERVICE_REGISTRY_TECHNIQUE: &str = "T1574.011";
const FILE_ASSOCIATION_TECHNIQUE: &str = "T1546.001";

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
    hive: Hive,
    technique: &'static str,
    severity: Severity,
    /// What the value is, for the alert's message.
    kind: &'static str,
    /// Whether Windows servicing writes the location when it installs or updates a component
    /// (a service's values): the servicing stack's own writes there are left out.
    written_by_servicing: bool,
}

/// The hives a location's key is looked for in.
#[derive(Clone, Copy)]
enum Hive {
    /// Any hive, and a key whose hive the sensor did not see.
    Any,
    /// A user's own COM classes, under `HKU`: a key the sensor resolved only.
    UserClasses,
}

/// The default value of a key, the one a COM server's path, a `TreatAs` CLSID and a verb's
/// command line are in.
const DEFAULT_VALUE: &str = "";
/// The value of a verb's `command` key naming a COM class Explorer runs the verb through.
const DELEGATE_EXECUTE_VALUE: &str = "delegateexecute";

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
        hive: Hive::Any,
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["currentversion", "runonce"],
        value_names: &[],
        hive: Hive::Any,
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
        written_by_servicing: false,
    },
    // A `RunOnceEx` entry's values sit one subkey below it; a value directly under
    // `RunOnceEx`, its `Flags` or `Title`, starts nothing.
    AutostartLocation {
        key_ending: &["currentversion", "runonceex", ANY],
        value_names: &[],
        hive: Hive::Any,
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["currentversion", "runservices"],
        value_names: &[],
        hive: Hive::Any,
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["currentversion", "runservicesonce"],
        value_names: &[],
        hive: Hive::Any,
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["policies", "explorer", "run"],
        value_names: &[],
        hive: Hive::Any,
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "autostart",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["windows nt", "currentversion", "winlogon"],
        value_names: &["shell", "userinit"],
        hive: Hive::Any,
        technique: WINLOGON_HELPER_TECHNIQUE,
        severity: Severity::Medium,
        kind: "Winlogon logon program",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["currentversion", "winlogon", "notify", ANY],
        value_names: &[],
        hive: Hive::Any,
        technique: WINLOGON_HELPER_TECHNIQUE,
        severity: Severity::Medium,
        kind: "Winlogon notification package",
        written_by_servicing: false,
    },
    // Ahead of the generic IFEO entry: the first match wins.
    AutostartLocation {
        key_ending: &[IFEO_KEY, ACCESSIBILITY_PROGRAM],
        value_names: &["debugger"],
        hive: Hive::Any,
        technique: ACCESSIBILITY_FEATURES_TECHNIQUE,
        severity: Severity::High,
        kind: "logon-screen accessibility debugger",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &[IFEO_KEY, ANY],
        value_names: &["debugger"],
        hive: Hive::Any,
        technique: IFEO_INJECTION_TECHNIQUE,
        severity: Severity::Medium,
        kind: "image file execution debugger",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["currentversion", "silentprocessexit", ANY],
        value_names: &["monitorprocess"],
        hive: Hive::Any,
        technique: IFEO_INJECTION_TECHNIQUE,
        severity: Severity::Medium,
        kind: "silent process exit monitor",
        written_by_servicing: false,
    },
    // The native programs smss.exe runs before Windows starts (`autocheck autochk *`).
    AutostartLocation {
        key_ending: &["control", "session manager"],
        value_names: &["bootexecute"],
        hive: Hive::Any,
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "boot-time native program",
        written_by_servicing: false,
    },
    // DLLs every process loading user32.dll loads (Secure Boot hosts ignore them).
    AutostartLocation {
        key_ending: &["windows nt", "currentversion", "windows"],
        value_names: &["appinit_dlls", "loadappinit_dlls"],
        hive: Hive::Any,
        technique: APPINIT_DLLS_TECHNIQUE,
        severity: Severity::Medium,
        kind: "AppInit DLL",
        written_by_servicing: false,
    },
    // DLLs every process calling CreateProcess loads.
    AutostartLocation {
        key_ending: &["session manager", "appcertdlls"],
        value_names: &[],
        hive: Hive::Any,
        technique: APPCERT_DLLS_TECHNIQUE,
        severity: Severity::Medium,
        kind: "AppCert DLL",
        written_by_servicing: false,
    },
    // The LSA packages are DLLs LSASS loads at boot, as SYSTEM, with every logon's
    // credentials in reach (a password filter sees every new password in clear): High.
    AutostartLocation {
        key_ending: &["control", "lsa"],
        value_names: &["authentication packages"],
        hive: Hive::Any,
        technique: AUTHENTICATION_PACKAGE_TECHNIQUE,
        severity: Severity::High,
        kind: "LSA authentication package",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["control", "lsa"],
        value_names: &["security packages"],
        hive: Hive::Any,
        technique: SECURITY_SUPPORT_PROVIDER_TECHNIQUE,
        severity: Severity::High,
        kind: "LSA security package",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["control", "lsa", "osconfig"],
        value_names: &["security packages"],
        hive: Hive::Any,
        technique: SECURITY_SUPPORT_PROVIDER_TECHNIQUE,
        severity: Severity::High,
        kind: "LSA security package",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["control", "lsa"],
        value_names: &["notification packages"],
        hive: Hive::Any,
        technique: PASSWORD_FILTER_TECHNIQUE,
        severity: Severity::High,
        kind: "LSA password filter",
        written_by_servicing: false,
    },
    // A DLL netsh.exe loads every time it runs.
    AutostartLocation {
        key_ending: &["microsoft", "netsh"],
        value_names: &[],
        hive: Hive::Any,
        technique: NETSH_HELPER_TECHNIQUE,
        severity: Severity::Medium,
        kind: "netsh helper DLL",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["control panel", "desktop"],
        value_names: &["scrnsave.exe"],
        hive: Hive::Any,
        technique: SCREENSAVER_TECHNIQUE,
        severity: Severity::Medium,
        kind: "screensaver",
        written_by_servicing: false,
    },
    // A component's `StubPath` runs at the next logon of every user who has not run it yet.
    AutostartLocation {
        key_ending: &["active setup", "installed components", ANY],
        value_names: &["stubpath"],
        hive: Hive::Any,
        technique: ACTIVE_SETUP_TECHNIQUE,
        severity: Severity::Medium,
        kind: "Active Setup stub",
        written_by_servicing: false,
    },
    // A port monitor's DLL is loaded by the spooler, as SYSTEM, at every boot.
    AutostartLocation {
        key_ending: &["control", "print", "monitors", ANY],
        value_names: &["driver"],
        hive: Hive::Any,
        technique: PORT_MONITOR_TECHNIQUE,
        severity: Severity::Medium,
        kind: "print port monitor",
        written_by_servicing: false,
    },
    // A time provider's DLL is loaded by the W32Time service, as LocalService, at its start.
    AutostartLocation {
        key_ending: &["w32time", "timeproviders", ANY],
        value_names: &["dllname"],
        hive: Hive::Any,
        technique: TIME_PROVIDER_TECHNIQUE,
        severity: Severity::Medium,
        kind: "time provider",
        written_by_servicing: false,
    },
    // The script Winlogon's userinit.exe runs at the user's logon, before the desktop.
    AutostartLocation {
        key_ending: &["environment"],
        value_names: &["userinitmprlogonscript"],
        hive: Hive::Any,
        technique: LOGON_SCRIPT_TECHNIQUE,
        severity: Severity::Medium,
        kind: "logon script",
        written_by_servicing: false,
    },
    // A print processor's DLL is loaded by the spooler, as SYSTEM, at its start.
    AutostartLocation {
        key_ending: &["print processors", ANY],
        value_names: &["driver"],
        hive: Hive::Any,
        technique: PRINT_PROCESSOR_TECHNIQUE,
        severity: Severity::Medium,
        kind: "print processor",
        written_by_servicing: false,
    },
    // An installed shim database (`sdbinst`), and the database a program is shimmed with: the
    // loader applies its fixes, an injected DLL among them, every time that program starts.
    AutostartLocation {
        key_ending: &["appcompatflags", "installedsdb", ANY],
        value_names: &["databasepath"],
        hive: Hive::Any,
        technique: APPLICATION_SHIMMING_TECHNIQUE,
        severity: Severity::Medium,
        kind: "shim database",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["appcompatflags", "custom", ANY],
        value_names: &[],
        hive: Hive::Any,
        technique: APPLICATION_SHIMMING_TECHNIQUE,
        severity: Severity::Medium,
        kind: "program shim",
        written_by_servicing: false,
    },
    // Where Explorer looks for the Startup folders: redirected, a folder of the writer's
    // choosing is started at every logon, out of STARTUP-FOLDER's sight.
    AutostartLocation {
        key_ending: &["currentversion", "explorer", "user shell folders"],
        value_names: &["startup", "common startup"],
        hive: Hive::Any,
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "Startup folder location",
        written_by_servicing: false,
    },
    // The SCM itself writes a service's values through a handle it opened at boot, so its own
    // writes reach the sensor as an unresolved key named by the service alone, and never end in
    // `Services\<service>`: what these read is a write that went around the SCM.
    AutostartLocation {
        key_ending: &["services", ANY],
        value_names: &["imagepath"],
        hive: Hive::Any,
        technique: SERVICE_REGISTRY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "service image path",
        written_by_servicing: true,
    },
    AutostartLocation {
        key_ending: &["services", ANY],
        value_names: &["failurecommand"],
        hive: Hive::Any,
        technique: SERVICE_REGISTRY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "service failure command",
        written_by_servicing: true,
    },
    // The DLL a shared svchost service runs from, read from `Parameters` or the service's key.
    AutostartLocation {
        key_ending: &["services", ANY, "parameters"],
        value_names: &["servicedll"],
        hive: Hive::Any,
        technique: SERVICE_REGISTRY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "service DLL",
        written_by_servicing: true,
    },
    AutostartLocation {
        key_ending: &["services", ANY],
        value_names: &["servicedll"],
        hive: Hive::Any,
        technique: SERVICE_REGISTRY_TECHNIQUE,
        severity: Severity::Medium,
        kind: "service DLL",
        written_by_servicing: true,
    },
    // A Wow6432Node class (`...\Wow6432Node\CLSID\{...}`) ends the same way.
    AutostartLocation {
        key_ending: &["clsid", ANY, "inprocserver32"],
        value_names: &[DEFAULT_VALUE],
        hive: Hive::UserClasses,
        technique: COM_HIJACKING_TECHNIQUE,
        severity: Severity::Medium,
        kind: "per-user COM in-process server",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["clsid", ANY, "inprochandler32"],
        value_names: &[DEFAULT_VALUE],
        hive: Hive::UserClasses,
        technique: COM_HIJACKING_TECHNIQUE,
        severity: Severity::Medium,
        kind: "per-user COM in-process handler",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["clsid", ANY, "localserver32"],
        value_names: &[DEFAULT_VALUE],
        hive: Hive::UserClasses,
        technique: COM_HIJACKING_TECHNIQUE,
        severity: Severity::Medium,
        kind: "per-user COM local server",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &["clsid", ANY, "treatas"],
        value_names: &[DEFAULT_VALUE],
        hive: Hive::UserClasses,
        technique: COM_HIJACKING_TECHNIQUE,
        severity: Severity::Medium,
        kind: "per-user COM class redirection",
        written_by_servicing: false,
    },
    AutostartLocation {
        key_ending: &[ANY, "shell", ANY, "command"],
        value_names: &[DEFAULT_VALUE, DELEGATE_EXECUTE_VALUE],
        hive: Hive::UserClasses,
        technique: FILE_ASSOCIATION_TECHNIQUE,
        severity: Severity::Medium,
        kind: "per-user file association command",
        written_by_servicing: false,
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

    /// Whether the write is Windows servicing installing or updating its own component at a
    /// location it writes, by the servicing stack's worker: `writer_image` is the writer's
    /// exec-time full image. An unknown image is never taken for it.
    pub(crate) fn is_windows_servicing(&self, writer_image: Option<&str>) -> bool {
        self.location.written_by_servicing && writer_image.is_some_and(is_servicing_stack_worker)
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
    let key = WrittenKey {
        components: lowercase_components(known_key_name(&event.key)),
        resolved: matches!(event.key, RegistryKey::Resolved { .. }),
    };
    let value_name = event.value_name.to_ascii_lowercase();
    AUTOSTART_LOCATIONS
        .iter()
        .find(|location| location.matches(&key, &value_name))
        .map(|location| AutostartWrite { event, location })
}

/// A written key's name as the locations read it.
struct WrittenKey {
    /// Lowercase, the hive first when `resolved`.
    components: Vec<String>,
    /// Whether the sensor saw the whole name, hive included.
    resolved: bool,
}

impl WrittenKey {
    /// Whether the key is under a user's own classes: `HKU\<sid>_Classes`, or the same hive by
    /// its other name, `HKU\<sid>\Software\Classes`.
    fn is_in_user_classes(&self) -> bool {
        let components: Vec<&str> = self.components.iter().map(String::as_str).collect();
        self.resolved
            && match components.as_slice() {
                ["hku", user_classes, ..] if user_classes.ends_with("_classes") => true,
                ["hku", _, "software", "classes", ..] => true,
                _ => false,
            }
    }
}

impl AutostartLocation {
    fn matches(&self, key: &WrittenKey, value_name: &str) -> bool {
        self.hive.holds(key)
            && ends_with(&key.components, self.key_ending)
            && (self.value_names.is_empty() || self.value_names.contains(&value_name))
    }
}

impl Hive {
    fn holds(self, key: &WrittenKey) -> bool {
        match self {
            Self::Any => true,
            Self::UserClasses => key.is_in_user_classes(),
        }
    }
}

/// Whether `image` is the servicing stack's `TiWorker.exe`, which runs from its own component
/// directory, `<drive>:\Windows\WinSxS\<arch>_microsoft-windows-servicingstack_<version>\`.
/// `WinSxS` is owned by `TrustedInstaller`: an administrator cannot drop a program there without
/// first taking ownership of it.
fn is_servicing_stack_worker(image: &str) -> bool {
    let lower = image.to_ascii_lowercase().replace('/', "\\");
    let Some((drive, path)) = lower.split_once(':') else {
        return false;
    };
    let components: Vec<&str> = path.split('\\').collect();
    drive.len() == 1
        && matches!(
            components.as_slice(),
            ["", "windows", "winsxs", component, "tiworker.exe"]
                if component.contains("_microsoft-windows-servicingstack_")
        )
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
