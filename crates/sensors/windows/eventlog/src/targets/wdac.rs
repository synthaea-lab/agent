//! WDAC (Code Integrity) audit and enforcement records.

use schema::{Event, EventMeta, POLICY_MECHANISM_WDAC, PolicyDenialEvent, User, time::now_ns};

use super::BlockOutcome;
use crate::xml::{self};

// ── WDAC (CodeIntegrity Operational) 3076 / 3077 (#283) ─────────────────────

pub(crate) const WDAC_EVENT_ENFORCED: u32 = 3077;
pub(crate) const WDAC_EVENT_AUDITED: u32 = 3076;

/// Normalizes a WDAC 3077 (blocked) / 3076 (audit mode, would have been
/// blocked) into a [`PolicyDenialEvent`], the shape `AppLocker` verdicts use.
///
/// - `object_path`: `File Name`, as the **NT device path** the event carries
///   (`\Device\HarddiskVolume3\...`): not converted to a drive letter here.
/// - `subject_context`: `Process Name` (also an NT path), the loader.
/// - `object_class`: `kernel-mode` / `user-mode` from `SI Signing Scenario`.
/// - `action`: `load`. `meta.pid` is 0: the event logs the policy engine,
///   not the loader's pid.
///
/// The issue's third id, 3033 (a DLL failed a signing level), is deliberately
/// not subscribed: 584 of them on one lab host in a day, all Chrome loading
/// its own DLLs. Skipped (cursor advances): a block without a file name, and
/// any other event id the filter let through.
pub(crate) fn normalize_wdac_block(block: &str) -> BlockOutcome {
    let Some(ev) = xml::parse_code_integrity_event(block) else {
        return BlockOutcome::Unparseable;
    };
    let record_id = ev.record_id;
    let enforced = match ev.event_id {
        WDAC_EVENT_ENFORCED => true,
        WDAC_EVENT_AUDITED => false,
        _ => return BlockOutcome::Filtered { record_id },
    };
    let Some(file_name) = ev.file_name else {
        return BlockOutcome::Filtered { record_id };
    };
    let object_class = match ev.signing_scenario {
        Some(0) => Some("kernel-mode".to_string()),
        Some(1) => Some("user-mode".to_string()),
        _ => None,
    };
    let event = Event::PolicyDenial(PolicyDenialEvent {
        meta: EventMeta {
            pid: 0,
            ppid: 0,
            user: User::Unknown,
            timestamp_ns: now_ns(),
            comm: String::new(),
            container: None, // attributed by the ETW sensor only (https://github.com/synthaea-lab/agent/issues/39)
            process_generation: None,
            parent_process_generation: None,
        },
        mechanism: POLICY_MECHANISM_WDAC.into(),
        subject_context: ev.process_name,
        object_context: None,
        object_class,
        action: Some("load".into()),
        enforced,
        object_path: Some(file_name),
    });
    BlockOutcome::Event { record_id, event }
}

#[cfg(test)]
mod tests {
    use schema::{Event, POLICY_MECHANISM_WDAC, PolicyDenialEvent};

    use super::*;
    use crate::targets::BlockOutcome;

    fn wdac_block(event_id: u32, data: &str) -> String {
        format!(
            "<Event><System><EventID>{event_id}</EventID><EventRecordID>8</EventRecordID></System><EventData>{data}</EventData></Event>"
        )
    }
    const WDAC_DATA: &str = r"<Data Name='File Name'>\Device\HarddiskVolume3\Users\Public\x.dll</Data><Data Name='Process Name'>\Device\HarddiskVolume3\Windows\System32\rundll32.exe</Data><Data Name='SI Signing Scenario'>1</Data>";
    fn wdac_denial(event_id: u32, data: &str) -> PolicyDenialEvent {
        match normalize_wdac_block(&wdac_block(event_id, data)) {
            BlockOutcome::Event {
                event: Event::PolicyDenial(e),
                ..
            } => e,
            other => panic!("expected a PolicyDenialEvent, got {other:?}"),
        }
    }

    #[test]
    fn wdac_3077_is_an_enforced_denial_and_3076_an_audit_one() {
        let blocked = wdac_denial(3077, WDAC_DATA);
        assert_eq!(blocked.mechanism, POLICY_MECHANISM_WDAC);
        assert!(blocked.enforced);
        assert_eq!(
            blocked.object_path.as_deref(),
            Some(r"\Device\HarddiskVolume3\Users\Public\x.dll")
        );
        assert_eq!(
            blocked.subject_context.as_deref(),
            Some(r"\Device\HarddiskVolume3\Windows\System32\rundll32.exe")
        );
        assert_eq!(blocked.object_class.as_deref(), Some("user-mode"));
        assert_eq!(blocked.action.as_deref(), Some("load"));
        assert!(!wdac_denial(3076, WDAC_DATA).enforced);
    }

    #[test]
    fn wdac_kernel_scenario_and_unknown_scenario() {
        let kernel = wdac_denial(3077, &WDAC_DATA.replace(">1<", ">0<"));
        assert_eq!(kernel.object_class.as_deref(), Some("kernel-mode"));
        let unknown = wdac_denial(3077, &WDAC_DATA.replace(">1<", ">7<"));
        assert_eq!(unknown.object_class, None);
    }

    #[test]
    fn wdac_without_a_file_name_or_with_another_id_is_skipped() {
        assert!(matches!(
            normalize_wdac_block(&wdac_block(
                3077,
                "<Data Name='SI Signing Scenario'>1</Data>"
            )),
            BlockOutcome::Filtered { record_id: 8 }
        ));
        // 3033 (a DLL failed a signing level) is Chrome noise: not subscribed,
        // and refused here if the filter ever let one through.
        assert!(matches!(
            normalize_wdac_block(&wdac_block(3033, WDAC_DATA)),
            BlockOutcome::Filtered { record_id: 8 }
        ));
    }
}
