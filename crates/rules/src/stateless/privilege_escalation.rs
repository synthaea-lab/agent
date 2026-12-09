//! Privilege Escalation (TA0004): container escape through procfs, dynamic linker
//! hijacking.

use schema::{ExecEvent, FileOpenEvent, detection::Severity};

use crate::Alert;

/// T1611 — Escape to Host: a containerized process opening `/proc/<pid>/root` reaches
/// through procfs into another process's root filesystem — normal containerized
/// workloads have no legitimate reason to do this. The textbook path is a container
/// run with a shared/host PID namespace (`--pid=host`) reaching `/proc/1/root` to
/// read/write the host's own filesystem (issue #80's suggested example). This needs
/// the container attribution #80 built, since the signal is "a containerized process
/// did X", not X alone — host-side tooling reaches into other processes'
/// `/proc/<pid>/root` constantly and legitimately (procfs walkers, `nsenter`,
/// debuggers); a bare-metal process doing this is unremarkable, a containerized one
/// almost never has a legitimate reason to.
///
/// Needs `event.meta.container` to be populated. Originally had a coverage gap here,
/// confirmed against a real Docker daemon: the sensor's attribution lost a race for a
/// process whose entire lifetime was one `open()` then exit (a bare `cat <path>`),
/// because attribution was read from `/proc/<pid>/cgroup` at drain time, after the pid
/// could already be gone. Closed by issue #204 — attribution is now keyed off a cgroup
/// id captured kernel-side at syscall time (see `container_id_from_cgroupfs`'s doc
/// comment in `sensor-linux`), which does not depend on the pid still existing by
/// drain time.
#[must_use]
pub(crate) fn check_proc_root_escape(event: &FileOpenEvent) -> Option<Alert> {
    let container = event.meta.container.as_ref()?;

    let mut segments = event.path.split('/').filter(|s| !s.is_empty());
    let is_proc_pid_root = matches!(segments.next(), Some("proc"))
        && segments.next().is_some_and(|s| s.parse::<u64>().is_ok())
        && matches!(segments.next(), Some("root"));
    if !is_proc_pid_root {
        return None;
    }

    Some(Alert {
        technique: "T1611",
        severity: Severity::High,
        message: format!(
            "pid={} comm={} container={}: opened {} — containerized process reaching \
             into another process's root filesystem via procfs, a common \
             container-escape path",
            event.meta.pid, event.meta.comm, container.id, event.path,
        ),
    })
}

/// T1574.006 — Hijack Execution Flow: Dynamic Linker Hijacking. `LD_PRELOAD` (and its
/// quieter `LD_AUDIT` sibling) force the dynamic linker to load an attacker-chosen
/// shared object into every dynamically linked exec that inherits the variable; a path
/// outside the linker's own trust set is exactly that shape. The trust set is the
/// built-in baseline ([`crate::ld_trust::LD_TRUST_PREFIXES`]) plus `extra_trust`, the
/// directories the host's `/etc/ld.so.conf` declares — seeded once at startup by
/// [`crate::RuleState::seed_ld_trust_from_system`], which is why this runs from
/// [`crate::RuleState::on_exec`] rather than [`evaluate_exec`](super::evaluate_exec).
/// A path already inside the trust set is standard operational use (some distros
/// ship a legitimate preload this way) and does not fire — no heuristics beyond the
/// trust set, same false-positive posture as `check_masquerading`.
///
/// Evidence-gated on [`ExecEvent::env_security`] actually carrying the variable
/// (#363): capture is a fixed allowlist, so this never scans the full environment for
/// names it doesn't already have — it only ever judges what the sensor chose to keep.
///
/// What it judges is every pair of both names, not the first one found: the process sets
/// the pairs it likes, and a trusted value placed before an untrusted one must not hide it.
/// Each value is read the way the loader reads it ([`crate::ld_trust::all_paths_trusted`]:
/// `:` and space separators, `..` resolved, a relative path never trusted, a bare filename
/// trusted only while `LD_LIBRARY_PATH` names nothing outside the trust set). Two things the
/// sensor could not capture whole count as evidence in their own right, because the
/// attacker chose to make them so and no ordinary process does: a value longer than the
/// capture slot ([`schema::ENV_VALUE_CUT`]), where the entries after the cut were never
/// seen, and a name set twice ([`schema::ENV_VALUE_REPEATED`]), where the loaders disagree
/// on which value loads.
#[must_use]
pub(crate) fn check_ld_preload_hijack(event: &ExecEvent, extra_trust: &[String]) -> Option<Alert> {
    let bare_names_trusted = event
        .env_security
        .iter()
        .filter(|(name, _)| name.as_str() == "LD_LIBRARY_PATH")
        .all(|(_, value)| {
            !value.contains(schema::ENV_VALUE_CUT)
                && value != schema::ENV_VALUE_REPEATED
                && crate::ld_trust::library_path_trusted(value, extra_trust)
        });
    event
        .env_security
        .iter()
        .filter(|(name, _)| name.as_str() == "LD_PRELOAD" || name.as_str() == "LD_AUDIT")
        .find_map(|(name, value)| {
            let why = if value == schema::ENV_VALUE_REPEATED {
                format!(
                    "{name} is set more than once, and the loaders disagree on which value \
                     loads"
                )
            } else if let Some(seen) = value.strip_suffix(schema::ENV_VALUE_CUT) {
                format!(
                    "{name}={seen} is longer than the capture slot, so the entries after it \
                     were not inspected"
                )
            } else if crate::ld_trust::all_paths_trusted(value, extra_trust, bare_names_trusted) {
                return None;
            } else {
                format!(
                    "{name}={value} loads a shared object outside the dynamic linker's \
                     trusted search path"
                )
            };
            Some(Alert {
                technique: "T1574.006",
                severity: Severity::High,
                message: format!("pid={} comm={}: {why}", event.meta.pid, event.meta.comm),
            })
        })
}

/// T1134.004 — Access Token Manipulation: Parent PID Spoofing. A process created
/// with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` names an attacker-chosen parent to
/// break lineage-based detection and inherit a more-trusted process's token and
/// context (a child reparented to `explorer.exe` or a signed service looks benign).
/// The sensor sets [`ExecEvent::spoofed_parent_pid`] only when the parent the
/// process *claimed* is a proven mismatch with the creator the kernel's own
/// creation record named ([`EventMeta::ppid`] carries that true creator), so this
/// is the mismatch itself — not a heuristic — and fires for no ordinary process,
/// whose claimed parent is its creator.
///
/// Legitimate reparenting flows produce the same mismatch — Windows and Defender
/// reparent `MpSigStub.exe` on a platform update, and UAC elevation reparents the
/// elevated process to the requester — so the raw mismatch is wrapped by
/// [`RuleState::check_parent_pid_spoof`](crate::RuleState) and suppressed when the
/// **true creator's** image is a known reparenting Windows service at a trusted
/// system path ([`is_legitimate_reparenting_service`]). That is why this runs from
/// [`crate::RuleState::on_exec`] and not from
/// [`evaluate_exec`](super::evaluate_exec): the true creator's image is read from
/// the process-fact tables, never from the spoofable claim.
///
/// Windows only: `spoofed_parent_pid` is always `None` on platforms whose sensors
/// cannot observe the creator (Linux/macOS).
#[must_use]
pub(crate) fn check_parent_pid_spoof(event: &ExecEvent) -> Option<Alert> {
    let claimed_parent_pid = event.spoofed_parent_pid?;
    Some(Alert {
        technique: "T1134.004",
        severity: Severity::High,
        message: format!(
            "pid={} comm={}: created with a spoofed parent — claims parent pid={claimed_parent_pid}, \
             but the kernel named pid={} as the true creator",
            event.meta.pid, event.meta.comm, event.meta.ppid,
        ),
    })
}

/// Windows services that legitimately reparent a process they create, producing the
/// same claimed-vs-creator mismatch an attacker's spoof does. Matched against the
/// **basename of the true creator's image** at a trusted system path (see
/// [`is_legitimate_reparenting_service`]):
/// - `msmpeng.exe` — the Defender antimalware engine. A Windows/Defender platform
///   update has it reparent `MpSigStub.exe` (and other platform binaries) under a new
///   version directory.
/// - `svchost.exe` — hosts the `AppInfo` service, which creates a UAC-elevated process
///   with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` set to the requester, so the elevated
///   app shows up as a child of the app that asked for elevation.
/// - `consent.exe` — the UAC consent UI `AppInfo` runs; included for the flows where the
///   creator the header names is the consent process rather than its `svchost` host.
///
/// Observed true-creator images are recorded in
/// `docs/sensors/windows/etw-enrichment.md`.
const REPARENTING_SERVICE_IMAGES: &[&str] = &["msmpeng.exe", "svchost.exe", "consent.exe"];

/// The last path component of a Windows or Unix image path, lowercased for the
/// case-insensitive compare NTFS names demand.
fn image_basename(path: &str) -> String {
    path.rsplit(['\\', '/'])
        .next()
        .unwrap_or(path)
        .to_ascii_lowercase()
}

/// Whether the **true creator's** image (the kernel-recorded creator, never the
/// spoofable claim) is one of the [`REPARENTING_SERVICE_IMAGES`] running from a
/// trusted system path — the shape of a legitimate reparent, not an evasion.
///
/// Anti-spoof, and deliberately stricter than [`policy::name_exclusion_applies`]: an
/// unknown or empty creator image is **not** excluded, because here trust suppresses a
/// detection, so the absence of evidence must not buy it (the posture of
/// `is_known_trusted`). A known image must both sit at a trusted system path *and* have
/// a reparenting service as its basename — so a `MsMpEng.exe` copied into a user
/// directory, or any untrusted creator, still raises T1134.004. An attacker cannot
/// forge the kernel's creator, nor write their payload into the Defender platform tree
/// or `System32`, so no reachable spoof matches.
#[must_use]
pub(crate) fn is_legitimate_reparenting_service(true_creator_image: Option<&str>) -> bool {
    let Some(path) = true_creator_image.filter(|path| !path.is_empty()) else {
        return false;
    };
    policy::name_exclusion_applies(Some(path))
        && REPARENTING_SERVICE_IMAGES.contains(&image_basename(path).as_str())
}

#[cfg(test)]
mod tests {
    use schema::ExecEvent;

    use super::{check_parent_pid_spoof, is_legitimate_reparenting_service};

    fn exec_with_spoofed_parent(spoofed_parent_pid: Option<u32>) -> ExecEvent {
        ExecEvent {
            meta: schema::EventMeta {
                pid: 6000,
                ppid: 5000,
                comm: "rundll32.exe".into(),
                ..schema::fixtures::meta()
            },
            spoofed_parent_pid,
            ..schema::fixtures::exec()
        }
    }

    #[test]
    fn a_spoofed_parent_raises_parent_pid_spoofing() {
        let alert = check_parent_pid_spoof(&exec_with_spoofed_parent(Some(100)))
            .expect("a proven spoof must raise T1134.004");
        assert_eq!(alert.technique, "T1134.004");
        assert!(
            alert.message.contains("claims parent pid=100") && alert.message.contains("pid=5000"),
            "the alert names both the claimed parent and the true creator: {}",
            alert.message
        );
    }

    #[test]
    fn an_ordinary_process_whose_parent_is_its_creator_is_silent() {
        assert!(check_parent_pid_spoof(&exec_with_spoofed_parent(None)).is_none());
    }

    #[test]
    fn defender_platform_engine_is_a_legitimate_reparenting_creator() {
        assert!(is_legitimate_reparenting_service(Some(
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MsMpEng.exe"
        )));
    }

    #[test]
    fn the_appinfo_service_host_in_system32_is_a_legitimate_reparenting_creator() {
        assert!(is_legitimate_reparenting_service(Some(
            r"C:\Windows\System32\svchost.exe"
        )));
        assert!(is_legitimate_reparenting_service(Some(
            r"C:\Windows\System32\consent.exe"
        )));
    }

    #[test]
    fn a_reparenting_service_name_outside_a_trusted_path_is_not_excluded() {
        // A renamed MsMpEng.exe in a user directory is the masquerade the path gate closes.
        assert!(!is_legitimate_reparenting_service(Some(
            r"C:\Users\bob\Downloads\MsMpEng.exe"
        )));
    }

    #[test]
    fn an_untrusted_true_creator_is_not_excluded() {
        assert!(!is_legitimate_reparenting_service(Some(
            r"C:\Users\bob\AppData\Local\Temp\payload.exe"
        )));
    }

    #[test]
    fn an_unknown_true_creator_is_not_excluded() {
        // Unlike `policy::name_exclusion_applies`, absence of an image does not buy trust
        // here: trust suppresses the alert, so an unknown creator still fires.
        assert!(!is_legitimate_reparenting_service(None));
        assert!(!is_legitimate_reparenting_service(Some("")));
    }

    #[test]
    fn an_ordinary_trusted_binary_that_is_not_a_reparenting_service_is_not_excluded() {
        // A trusted-path creator still has to be one of the reparenting services.
        assert!(!is_legitimate_reparenting_service(Some(
            r"C:\Windows\System32\cmd.exe"
        )));
    }
}
