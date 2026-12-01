//! Execution (TA0002): command-line content of a single exec.

use schema::{ExecEvent, detection::Severity};

use crate::Alert;

/// T1059.004 — Command and Scripting Interpreter: Unix Shell, sub-case base64-encoded
/// command. Deliberately simple heuristic (`base64` substrings + a decode flag): no
/// entropy analysis here — that is the role of the ML model as a complement, not of
/// this deterministic rule.
///
/// The heuristic alone cannot tell apt's own `base64 -d` (it decodes package indices,
/// ~36 children per `apt-get update`/`install`) from an attacker's stager — the two argv
/// are identical. The package-manager false positive is removed one level up, in
/// [`crate::RuleState::on_exec`], which gates this alert on the process's lineage
/// ([`image_is_package_manager`]); this function stays a pure single-event predicate.
#[must_use]
pub(crate) fn check_base64_decode(event: &ExecEvent) -> Option<Alert> {
    let cmdline = &event.cmdline;
    let has_base64 = cmdline.contains("base64");
    let has_decode_flag =
        cmdline.contains("-d") || cmdline.contains("-D") || cmdline.contains("--decode");
    if has_base64 && has_decode_flag {
        Some(Alert {
            technique: "T1059.004",
            severity: Severity::Medium,
            message: format!(
                "pid={} comm={}: command line contains a base64 decode: {cmdline}",
                event.meta.pid, event.meta.comm,
            ),
        })
    } else {
        None
    }
}

/// The basename of a `/`- or `\`-separated path.
fn basename(path: &str) -> &str {
    path.rsplit(['/', '\\']).next().unwrap_or(path)
}

/// Package managers and their first-party helpers whose process tree legitimately runs
/// `base64 -d`. APT decodes its signing keys this way on every `apt-get update`/`install`:
/// the observed tree is `apt-get → /usr/lib/apt/methods/gpgv → /usr/bin/apt-key → base64 -d`,
/// 36 decodes per run (benign-apt corpus, debian12, 2026-11-30). `apt-key` is the direct
/// parent of all of them; the package-manager front ends cover the install maintainer-script
/// path and other distros' managers. Matched on an **image basename**, so these are full
/// names, not the kernel's 15-byte `comm` truncations
/// ([`PACKAGE_MANAGERS`](super::indicator_removal)); keep the overlapping entries in sync by
/// hand if either changes.
const PACKAGE_MANAGER_IMAGE_NAMES: &[&str] = &[
    "rpm", "dpkg", "apt", "apt-get", "aptitude", "apt-key", "dnf", "yum", "zypper", "pacman",
    "apk", "snapd",
];

/// APT's transport and verification back ends (`http`, `https`, `store`, `gpgv`, ...), each
/// spawned by `apt-get` to fetch, verify and decode an index or key. A root-owned system
/// directory only a privileged installer writes to, so a process whose image lives here is
/// one of apt's own.
const APT_METHODS_DIR: &str = "/usr/lib/apt/methods/";

/// Whether `image` is a genuine package-manager process or apt helper — the evidence that
/// tells apt's own `base64 -d` apart from an attacker's stager when
/// [`crate::RuleState::check_base64_decode`] inspects the lineage of a base64 decode.
///
/// Keyed on the exec-time **image** at a trusted system path, the way
/// [`is_auth_stack`](crate::credfiles) keys on image and gated by the same
/// [`policy::name_exclusion_applies`]: a `prctl(PR_SET_NAME, "dpkg")` on an attacker binary,
/// or a copy under `/tmp`, does not match. Positive evidence only — an unknown or empty image
/// is **not** a package manager (a suppression must not be bought by a sensor limitation, so
/// the posture is the opposite of `name_exclusion_applies`, which keeps a name exclusion when
/// the image is unknown). A `..` component is refused outright so a path that escapes the
/// trusted prefix cannot borrow its trust (the hole `policy::service_main_path_is_trusted`
/// closes for its kill shield).
#[must_use]
pub(crate) fn image_is_package_manager(image: Option<&str>) -> bool {
    let Some(path) = image.filter(|path| !path.is_empty()) else {
        return false;
    };
    if path.split('/').any(|component| component == "..") {
        return false;
    }
    if !policy::name_exclusion_applies(Some(path)) {
        return false;
    }
    PACKAGE_MANAGER_IMAGE_NAMES.contains(&basename(path)) || path.starts_with(APT_METHODS_DIR)
}

/// T1059.001 — Command and Scripting Interpreter: `PowerShell`, sub-case
/// base64-encoded command (`-EncodedCommand` / `-enc`). Same philosophy as
/// `check_base64_decode`: deterministic substring heuristic on the cmdline, no
/// entropy analysis (that is the ML model's role as a complement, per
/// `threat-model.md`).
///
/// Matches the `PowerShell` parameter alias `-EncodedCommand` in its canonical
/// form and the short truncation `-enc` — the two shapes observed in T1059.001
/// tradecraft in the wild. Rarer intermediate truncations (`-e`, `-en`,
/// `-enco`, ...) are accepted by `PowerShell` itself but are a follow-up
/// widening once we have telemetry to guide the trade-off against false
/// positives (any shell script with a token starting with `-e` is very common
/// on Linux).
///
/// Requires the cmdline to also mention a `PowerShell` interpreter
/// (`powershell` on Windows via `powershell.exe`, `pwsh` on Linux/macOS and
/// `PowerShell` Core on Windows) to filter out unrelated
/// `-enc`/`-encodedcommand` tokens (an `openssl enc` pipeline, a fictitious
/// tool with its own `-encodedcommand` flag, ...). Both anchor strings are
/// specific enough that false positives are negligible in practice.
/// Case-insensitive on the full string — `PowerShell` parameter names and
/// image paths are.
#[must_use]
pub(crate) fn check_encoded_powershell(event: &ExecEvent) -> Option<Alert> {
    let cmdline = &event.cmdline;
    let cmdline_lower = cmdline.to_ascii_lowercase();
    let mentions_powershell =
        cmdline_lower.contains("powershell") || cmdline_lower.contains("pwsh");
    if !mentions_powershell {
        return None;
    }
    let has_encoded_flag = cmdline_lower
        .split(|c: char| c.is_whitespace() || c == '\0')
        .any(|token| token == "-encodedcommand" || token == "-enc");
    if has_encoded_flag {
        Some(Alert {
            technique: "T1059.001",
            severity: Severity::Medium,
            message: format!(
                "pid={} comm={}: PowerShell EncodedCommand invocation: {cmdline}",
                event.meta.pid, event.meta.comm,
            ),
        })
    } else {
        None
    }
}

#[cfg(test)]
mod package_manager_image_tests {
    use super::image_is_package_manager;

    #[test]
    fn package_managers_at_a_trusted_system_path_are_recognised() {
        for image in [
            "/usr/bin/dpkg",
            "/usr/bin/apt",
            "/usr/bin/apt-get",
            "/sbin/apk",
            "/usr/bin/dnf",
            // apt's key-verification helper — the direct parent of apt's `base64 -d`.
            "/usr/bin/apt-key",
            // apt's transport/verification back ends, under /usr/lib/apt/methods.
            "/usr/lib/apt/methods/store",
            "/usr/lib/apt/methods/https",
            "/usr/lib/apt/methods/gpgv",
        ] {
            assert!(image_is_package_manager(Some(image)), "{image}");
        }
    }

    #[test]
    fn a_renamed_copy_or_a_non_package_manager_is_not_recognised() {
        for image in [
            // A package-manager name outside the system directories: a masquerade.
            "/tmp/dpkg",
            "/home/bob/apt-get",
            // A `..` escape of the trusted prefix cannot borrow its trust.
            "/usr/../tmp/dpkg",
            // A real system binary that is not a package manager.
            "/usr/bin/base64",
            "/bin/sh",
            // The methods directory name must be the real one, not a near miss.
            "/usr/lib/apt/method/store",
        ] {
            assert!(!image_is_package_manager(Some(image)), "{image}");
        }
    }

    #[test]
    fn an_unknown_image_is_not_a_package_manager() {
        // Positive evidence only: a sensor limitation must not buy the suppression (the
        // opposite posture to `policy::name_exclusion_applies`).
        assert!(!image_is_package_manager(None));
        assert!(!image_is_package_manager(Some("")));
    }
}
