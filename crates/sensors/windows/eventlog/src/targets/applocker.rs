//! `AppLocker` audit and block records.

use schema::{Event, EventMeta, POLICY_MECHANISM_APPLOCKER, PolicyDenialEvent, User, time::now_ns};

use super::BlockOutcome;
use crate::xml::{self};

// ── Events 8003/8004 — `AppLocker` EXE/DLL audit/block (Microsoft-Windows-AppLocker/EXE and DLL)
//
// `AppLocker`'s operational channel is on by default where `AppLocker` ships, with no
// `auditpol` toggle. A channel disabled by group policy returns nothing: a coverage
// gap the start-up channel check logs.

/// `AppLocker` event id for "blocked" (enforce mode).
pub(crate) const APPLOCKER_EVENT_BLOCKED: u32 = 8004;
/// `AppLocker` event id for "allowed, but would have been blocked" (audit
/// mode). Same payload shape as 8004.
pub(crate) const APPLOCKER_EVENT_AUDITED: u32 = 8003;
pub(crate) const APPLOCKER_MSI_AUDITED: u32 = 8006;
pub(crate) const APPLOCKER_MSI_BLOCKED: u32 = 8007;
pub(crate) const APPLOCKER_PACKAGED_EXEC_AUDITED: u32 = 8021;
pub(crate) const APPLOCKER_PACKAGED_EXEC_BLOCKED: u32 = 8022;
pub(crate) const APPLOCKER_PACKAGED_DEPLOY_AUDITED: u32 = 8024;
pub(crate) const APPLOCKER_PACKAGED_DEPLOY_BLOCKED: u32 = 8025;

/// Normalizes a blocked or audit-only `AppLocker` decision into a
/// [`PolicyDenialEvent`] (#427):
/// 8004/8007/8022/8025 are enforced denials, 8003/8006/8021/8024 are audit
/// decisions (`enforced: false`) —
/// the `SELinux` enforcing/permissive split, which is what lets a rule tell
/// "stopped at the OS boundary" from "ran, and policy only noticed".
///
/// - `object_path`: `FullFilePath` when the event carries it (real path,
///   original case); otherwise `FilePath`, expanded from `AppLocker`'s path
///   variables (`%OSDRIVE%\USERS\...` → `C:\USERS\...`) so path-based rules
///   can still match it.
/// - `object_class`: the rule collection (`EXE`, `DLL`, `MSI`, `SCRIPT`, `APPX`), as reported.
/// - `action`: `install` for packaged-app deployment decisions, `execute` otherwise.
/// - `meta.pid`: `<Execution ProcessID>`, the process that tried to launch
///   the image — the actor. Not `TargetProcessId`, which names the process
///   being created for the image itself (lab-checked for 8003 and 8004, #529).
/// - `meta.user`: `TargetUser`, the SID whose execution was refused.
/// - `meta.comm`: empty. The event carries the launcher's pid but not its
///   name, and the image's leaf name — what the pre-#427 `FileOpenEvent` put
///   there — names the *object*, not the actor.
///
/// Skipped (cursor still advances): a block without `FilePath` or a packaged
/// app's `Package` identity (nothing to attribute), and any event id outside
/// the audit/enforced allowlist that an `XPath` filter let through — don't guess
/// a verdict for an event we haven't seen the shape of.
pub(crate) fn normalize_applocker_block(block: &str) -> BlockOutcome {
    let Some(ev) = xml::parse_applocker_event(block) else {
        return BlockOutcome::Unparseable;
    };
    let record_id = ev.record_id;
    let enforced = match ev.event_id {
        APPLOCKER_EVENT_BLOCKED
        | APPLOCKER_MSI_BLOCKED
        | APPLOCKER_PACKAGED_EXEC_BLOCKED
        | APPLOCKER_PACKAGED_DEPLOY_BLOCKED => true,
        APPLOCKER_EVENT_AUDITED
        | APPLOCKER_MSI_AUDITED
        | APPLOCKER_PACKAGED_EXEC_AUDITED
        | APPLOCKER_PACKAGED_DEPLOY_AUDITED => false,
        _ => return BlockOutcome::Filtered { record_id },
    };
    if ev.file_path.is_empty() {
        return BlockOutcome::Filtered { record_id };
    }
    let path = ev.full_file_path.unwrap_or_else(|| {
        xml::expand_applocker_path(&ev.file_path, |name| std::env::var(name).ok())
    });
    let user = ev.target_user.map_or(User::Unknown, |sid| User::Windows {
        sid,
        integrity_level: None,
    });
    let event = Event::PolicyDenial(PolicyDenialEvent {
        meta: EventMeta {
            pid: ev.pid,
            ppid: 0,
            user,
            timestamp_ns: now_ns(),
            comm: String::new(),
            container: None, // attributed by the ETW sensor only (https://github.com/synthaea-lab/agent/issues/39)
            process_generation: None,
            parent_process_generation: None,
        },
        mechanism: POLICY_MECHANISM_APPLOCKER.into(),
        subject_context: None,
        object_context: None,
        object_class: Some(ev.policy_name).filter(|p| !p.is_empty()),
        action: Some(
            if matches!(
                ev.event_id,
                APPLOCKER_PACKAGED_DEPLOY_AUDITED | APPLOCKER_PACKAGED_DEPLOY_BLOCKED
            ) {
                "install"
            } else {
                "execute"
            }
            .into(),
        ),
        enforced,
        object_path: Some(path),
    });
    BlockOutcome::Event { record_id, event }
}

#[cfg(test)]
mod tests {

    use schema::{Event, POLICY_MECHANISM_APPLOCKER, PolicyDenialEvent};

    use super::*;
    use crate::targets::BlockOutcome;

    fn applocker_block(event_id: u32) -> String {
        format!(
            "<Event><System><EventID>{event_id}</EventID><EventRecordID>7</EventRecordID><Execution ProcessID='4242' ThreadID='1'/></System>\
            <UserData><RuleAndFileData><PolicyName>EXE</PolicyName>\
            <TargetUser>S-1-5-21-1-2-3-1001</TargetUser><TargetProcessId>42</TargetProcessId>\
            <FilePath>%OSDRIVE%\\USERS\\X\\EVIL.EXE</FilePath></RuleAndFileData></UserData></Event>"
        )
    }

    fn policy_denial(event_id: u32) -> PolicyDenialEvent {
        match normalize_applocker_block(&applocker_block(event_id)) {
            BlockOutcome::Event {
                record_id: 7,
                event: Event::PolicyDenial(denial),
            } => denial,
            other => panic!("expected a PolicyDenial event, got {other:?}"),
        }
    }

    fn applocker_decision_xml(event_id: u32, channel: &str, policy_name: &str) -> String {
        let object = if policy_name == "APPX" {
            "<PackageLength>14</PackageLength><Package>Contoso.Reader</Package>"
        } else if policy_name == "SCRIPT" {
            "<FilePathLength>18</FilePathLength><FilePath>C:\\Users\\X\\RUN.PS1</FilePath>"
        } else {
            "<FilePathLength>22</FilePathLength><FilePath>C:\\Users\\X\\INSTALL.MSI</FilePath>"
        };
        let policy_length = policy_name.len();
        format!(
            "<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'><System><Provider Name='Microsoft-Windows-AppLocker' Guid='{{cbda4dbf-8d5d-4f69-9578-be14aa540d22}}'/><EventID Qualifiers='0'>{event_id}</EventID><Version>0</Version><Level>2</Level><TimeCreated SystemTime='2026-10-01T12:00:00.0000000Z'/><EventRecordID>991</EventRecordID><Correlation/><Execution ProcessID=\"4242\" ThreadID=\"8\"/><Channel>{channel}</Channel><Computer>HOST</Computer><Security UserID='S-1-5-21-1-2-3-1001'/></System><UserData><RuleAndFileData xmlns='http://schemas.microsoft.com/schemas/event/Microsoft.Windows/1.0.0.0'><PolicyNameLength>{policy_length}</PolicyNameLength><PolicyName>{policy_name}</PolicyName><RuleId>{{00000000-0000-0000-0000-000000000000}}</RuleId><RuleNameLength>4</RuleNameLength><RuleName>Rule</RuleName><RuleSddlLength>1</RuleSddlLength><RuleSddl>-</RuleSddl><TargetUser>S-1-5-21-1-2-3-1001</TargetUser><TargetProcessId>7777</TargetProcessId>{object}<FqbnLength>1</FqbnLength><Fqbn>-</Fqbn></RuleAndFileData></UserData></Event>"
        )
    }

    #[test]
    fn applocker_other_channels_reuse_policy_denial_and_ignore_localized_channel_text() {
        for (event_id, channel, policy_name, enforced, action) in [
            (
                8006,
                "Microsoft-Windows-AppLocker/MSI et Script",
                "MSI",
                false,
                "execute",
            ),
            (
                8007,
                "Microsoft-Windows-AppLocker/MSI et Script",
                "MSI",
                true,
                "execute",
            ),
            (
                8006,
                "Microsoft-Windows-AppLocker/MSI et Script",
                "SCRIPT",
                false,
                "execute",
            ),
            (
                8007,
                "Microsoft-Windows-AppLocker/MSI et Script",
                "SCRIPT",
                true,
                "execute",
            ),
            (
                8021,
                "Microsoft-Windows-AppLocker/Packaged app-Execution",
                "APPX",
                false,
                "execute",
            ),
            (
                8022,
                "Microsoft-Windows-AppLocker/Packaged app-Execution",
                "APPX",
                true,
                "execute",
            ),
            (
                8024,
                "Microsoft-Windows-AppLocker/Packaged app-Deployment",
                "APPX",
                false,
                "install",
            ),
            (
                8025,
                "Microsoft-Windows-AppLocker/Packaged app-Deployment",
                "APPX",
                true,
                "install",
            ),
        ] {
            let block = applocker_decision_xml(event_id, channel, policy_name);
            let BlockOutcome::Event {
                record_id: 991,
                event: Event::PolicyDenial(denial),
            } = normalize_applocker_block(&block)
            else {
                panic!("event {event_id} should reuse PolicyDenial");
            };
            assert_eq!(denial.mechanism, POLICY_MECHANISM_APPLOCKER);
            assert_eq!(denial.enforced, enforced, "event id {event_id}");
            assert_eq!(denial.object_class.as_deref(), Some(policy_name));
            assert_eq!(
                denial.action.as_deref(),
                Some(action),
                "event id {event_id}"
            );
            assert_eq!(denial.meta.pid, 4242, "event id {event_id}");
            assert_eq!(
                denial.object_path.as_deref(),
                Some(if policy_name == "APPX" {
                    "Contoso.Reader"
                } else if policy_name == "SCRIPT" {
                    "C:\\Users\\X\\RUN.PS1"
                } else {
                    "C:\\Users\\X\\INSTALL.MSI"
                }),
                "event id {event_id}"
            );
        }
    }

    #[test]
    fn applocker_allow_events_and_unrecognized_ids_are_skipped() {
        for event_id in [8005, 8020, 8023, 8035, 8028, 8029, 8999] {
            let outcome = normalize_applocker_block(&applocker_decision_xml(
                event_id,
                "localized channel name",
                "APPX",
            ));
            assert_eq!(
                outcome,
                BlockOutcome::Filtered { record_id: 991 },
                "event id {event_id} is not a denial"
            );
        }
    }

    // Windows only: the path variable is expanded from the `SystemDrive` environment variable.
    #[cfg(windows)]
    #[test]
    fn applocker_8004_is_an_enforced_policy_denial() {
        use schema::User;

        let denial = policy_denial(8004);
        assert_eq!(denial.mechanism, POLICY_MECHANISM_APPLOCKER);
        assert!(denial.enforced);
        assert_eq!(denial.object_class.as_deref(), Some("EXE"));
        assert_eq!(denial.action.as_deref(), Some("execute"));
        let path = denial.object_path.expect("object_path");
        assert!(
            !path.starts_with('%'),
            "path variable left unexpanded: {path}"
        );
        assert!(path.ends_with("\\USERS\\X\\EVIL.EXE"), "{path}");
        // The launcher (Execution ProcessID), not the image's TargetProcessId.
        assert_eq!(denial.meta.pid, 4242);
        assert!(
            denial.meta.comm.is_empty(),
            "comm must not name the refused image: {}",
            denial.meta.comm
        );
        assert_eq!(
            denial.meta.user,
            User::Windows {
                sid: "S-1-5-21-1-2-3-1001".into(),
                integrity_level: None,
            }
        );
    }

    #[test]
    fn applocker_prefers_full_file_path_over_the_expanded_variable_path() {
        // Trimmed from the real 8003 captured in the lab (#427, see xml/records/applocker.rs).
        let block = "<Event><System><EventID>8003</EventID><EventRecordID>24</EventRecordID></System>\
            <UserData><RuleAndFileData><PolicyName>EXE</PolicyName>\
            <TargetUser>S-1-5-21-1-2-3-1001</TargetUser><TargetProcessId>7092</TargetProcessId>\
            <FilePath>%OSDRIVE%\\USERS\\PUBLIC\\TEST8003.EXE</FilePath>\
            <FullFilePath>C:\\Users\\Public\\test8003.exe</FullFilePath>\
            </RuleAndFileData></UserData></Event>";
        let outcome = normalize_applocker_block(block);
        let BlockOutcome::Event {
            event: Event::PolicyDenial(denial),
            ..
        } = outcome
        else {
            panic!("expected a PolicyDenial event, got {outcome:?}");
        };
        assert!(!denial.enforced);
        assert_eq!(
            denial.object_path.as_deref(),
            Some("C:\\Users\\Public\\test8003.exe")
        );
    }

    #[test]
    fn a_real_8004_is_an_enforced_denial_of_its_full_file_path() {
        // Trimmed from the real 8004 captured in the lab (#529, see xml/records/applocker.rs).
        let block = "<Event><System><EventID>8004</EventID><EventRecordID>29</EventRecordID><Execution ProcessID='7764' ThreadID='8072'/></System>\
            <UserData><RuleAndFileData><PolicyName>EXE</PolicyName>\
            <TargetUser>S-1-5-21-1-2-3-1001</TargetUser><TargetProcessId>9184</TargetProcessId>\
            <FilePath>%OSDRIVE%\\USERS\\PUBLIC\\TEST8004.EXE</FilePath>\
            <FileHashLength>0</FileHashLength><FileHash></FileHash><Fqbn>-</Fqbn>\
            <FullFilePath>C:\\Users\\Public\\test8004.exe</FullFilePath>\
            </RuleAndFileData></UserData></Event>";
        let outcome = normalize_applocker_block(block);
        let BlockOutcome::Event {
            record_id: 29,
            event: Event::PolicyDenial(denial),
        } = outcome
        else {
            panic!("expected a PolicyDenial event, got {outcome:?}");
        };
        assert!(denial.enforced);
        assert_eq!(
            denial.object_path.as_deref(),
            Some("C:\\Users\\Public\\test8004.exe")
        );
        assert_eq!(denial.meta.pid, 7764);
    }

    #[test]
    fn applocker_8003_is_an_audit_mode_policy_denial() {
        let denial = policy_denial(8003);
        assert_eq!(denial.mechanism, POLICY_MECHANISM_APPLOCKER);
        assert!(!denial.enforced);
    }

    #[test]
    fn applocker_unknown_event_id_is_skipped_but_advances_the_cursor() {
        assert_eq!(
            normalize_applocker_block(&applocker_block(8002)),
            BlockOutcome::Filtered { record_id: 7 }
        );
    }

    #[test]
    fn applocker_without_file_path_is_skipped() {
        let block = "<Event><System><EventID>8004</EventID><EventRecordID>9</EventRecordID></System>\
            <UserData><RuleAndFileData><PolicyName>EXE</PolicyName></RuleAndFileData></UserData></Event>";
        assert_eq!(
            normalize_applocker_block(block),
            BlockOutcome::Filtered { record_id: 9 }
        );
    }
}
