//! RUN-KEY: a value written under a registry `Run` or `RunOnce` key (T1547.001), over the ETW
//! sensor's [`schema::RegistrySetEvent`]. Windows starts every value of these keys at logon
//! (`RunOnce`: once, then deletes it), so a new value there is a program set to start with the
//! user's or the machine's session: the most common persistence on Windows.
//!
//! The key is read from its last components, whatever its hive and form: `HKLM\...`,
//! `HKU\<sid>\...`, the 32-bit view under `Wow6432Node`, and an unresolved key's relative name
//! (a key opened below a root the sensor never saw opened) all end the same way. Windows 11
//! 26300 delivers no value data, so the alert names the key, the value and the writer, never
//! the command the value starts.
//!
//! No writer is left out, by image or by path. Measured on the Windows 11 lab (build 26200,
//! 2026-12-07): 200 scenario runs, the benign corpus included, held 25 089 registry writes and
//! not one under a `Run` or `RunOnce` key but those of `registry-run-key`. Installers and updaters
//! that register themselves (`OneDrive`, Teams) do write here on real hosts; their writes are
//! the same act as an attacker's, so they are reported at Medium and left to the analyst, not
//! hidden behind an install path a payload could also be copied to.

use schema::{RegistryKey, RegistrySetEvent, detection::Severity};

use crate::Alert;

/// A named constant: `tools/attack-coverage.py` reads a technique from a string constant.
const RUN_KEY_TECHNIQUE: &str = "T1547.001";

/// One RUN-KEY alert per (writer pid, process generation, key and value) per window: a writer
/// that sets the same value again and again (an updater's loop) is one finding.
pub(crate) const RUN_KEY_ALERT_WINDOW_NS: u64 = 300_000_000_000; // 5 min

/// The last components of the keys whose values Windows starts at logon, lowercase:
/// `...\CurrentVersion\Run`, `RunOnce`, `RunOnceEx` (whose values sit one subkey below it),
/// the legacy `RunServices` pair, and the Group Policy `...\Policies\Explorer\Run`.
const AUTOSTART_KEY_ENDINGS: &[&[&str]] = &[
    &["currentversion", "run"],
    &["currentversion", "runonce"],
    &["currentversion", "runonceex", "*"],
    &["currentversion", "runservices"],
    &["currentversion", "runservicesonce"],
    &["policies", "explorer", "run"],
];

/// The name a write's key is known by: the full path, or the part below an unknown root.
fn known_key_name(key: &RegistryKey) -> &str {
    match key {
        RegistryKey::Resolved { path } => path,
        RegistryKey::Unresolved { relative_name } => relative_name,
    }
}

/// Whether `components` ends with `ending` (`*` matching any one component).
fn ends_with(components: &[String], ending: &[&str]) -> bool {
    components.len() >= ending.len()
        && components[components.len() - ending.len()..]
            .iter()
            .zip(ending)
            .all(|(component, want)| *want == "*" || component == want)
}

/// Whether `key_name` is a `Run` or `RunOnce` key, in any hive or view.
fn is_autostart_key(key_name: &str) -> bool {
    let components: Vec<String> = key_name
        .split('\\')
        .filter(|component| !component.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    AUTOSTART_KEY_ENDINGS
        .iter()
        .any(|ending| ends_with(&components, ending))
}

/// The key and value a RUN-KEY alert is deduplicated on, lowercase as the registry compares
/// them; `None` when the write is not under a `Run` or `RunOnce` key.
pub(crate) fn autostart_value(event: &RegistrySetEvent) -> Option<String> {
    let key_name = known_key_name(&event.key);
    is_autostart_key(key_name)
        .then(|| format!(r"{key_name}\{}", event.value_name).to_ascii_lowercase())
}

/// RUN-KEY, before deduplication: the alert a write under a `Run` or `RunOnce` key raises.
/// `writer_image` is the writer's exec-time full image, when known.
pub(crate) fn run_key_alert(event: &RegistrySetEvent, writer_image: Option<&str>) -> Alert {
    let value = if event.value_name.is_empty() {
        "(Default)"
    } else {
        &event.value_name
    };
    Alert {
        technique: RUN_KEY_TECHNIQUE,
        severity: Severity::Medium,
        message: format!(
            "pid={} comm={} image={}: set autostart value {value} under {}",
            event.meta.pid,
            event.meta.comm,
            writer_image.unwrap_or("unknown"),
            known_key_name(&event.key),
        ),
    }
}
