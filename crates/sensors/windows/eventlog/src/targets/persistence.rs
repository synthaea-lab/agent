//! Persistence artifacts reported as file opens: service installs, scheduled tasks, account creation.

use std::{fs::File, io::Read, path::Path};

use schema::{
    Event, EventMeta, FLAG_PERSISTENCE_ACCOUNT_ARTIFACT, FLAG_PERSISTENCE_ARTIFACT,
    FLAG_PERSISTENCE_TASK_ARTIFACT, FLAG_PERSISTENCE_TASK_UPDATE_ARTIFACT, FileOpenEvent, User,
    time::now_ns,
};

use super::BlockOutcome;
use crate::xml::{self};

/// The meta shape shared by the three persistence-artifact targets, which all
/// reuse [`FileOpenEvent`] rather than defining event types of
/// their own.
pub(crate) fn persistence_file_open(pid: u32, comm: String, path: String, flags: u32) -> Event {
    Event::FileOpen(FileOpenEvent {
        meta: EventMeta {
            pid,
            ppid: 0,
            user: User::Unknown,
            timestamp_ns: now_ns(),
            comm,
            container: None, // attributed by the ETW sensor only (https://github.com/synthaea-lab/agent/issues/39)
            process_generation: None,
            parent_process_generation: None,
        },
        path,
        flags,
    })
}

// ── Event 7045 — service install (T1543.003) ─────────────────────────────────

/// A 7045 without a service name or image path is unusable — the alert quotes
/// them as `comm`/`path`. Skip, advancing the cursor.
pub(crate) fn normalize_service_install(block: &str) -> BlockOutcome {
    let Some(install) = xml::parse_service_install_block(block) else {
        return BlockOutcome::Unparseable;
    };
    let record_id = install.record_id;
    if install.service_name.is_empty() || install.image_path.is_empty() {
        return BlockOutcome::Filtered { record_id };
    }
    let event = persistence_file_open(
        install.pid,
        install.service_name,
        install.image_path,
        FLAG_PERSISTENCE_ARTIFACT,
    );
    BlockOutcome::Event { record_id, event }
}

/// Same tolerance rule as [`normalize_service_install`].
pub(crate) fn normalize_scheduled_task(block: &str) -> BlockOutcome {
    let Some(task) = xml::parse_scheduled_task_block(block) else {
        return BlockOutcome::Unparseable;
    };
    normalize_task(task, FLAG_PERSISTENCE_TASK_ARTIFACT)
}

/// Shared by 4698 (creation) and 4702 (update): only the parser and the flag
/// differ between the two. A task with no name is filtered; an unreadable action
/// is reported, not skipped.
pub(crate) fn normalize_task(task: xml::ScheduledTaskEvent, flag: u32) -> BlockOutcome {
    let record_id = task.record_id;
    if task.task_name.is_empty() {
        return BlockOutcome::Filtered { record_id };
    }
    // A task whose action we cannot read is still a persistence artifact: report
    // it with a placeholder path instead of dropping it (#422). Every action is
    // read, not only the first (#443): a benign first action must not hide a
    // malicious second one — on creation or on update alike.
    let (path, mut flags) = match xml::task_actions_display(&task.task_content) {
        Some(actions) => (actions, flag),
        None => (
            xml::TASK_ACTION_UNKNOWN.to_string(),
            flag | schema::FLAG_PERSISTENCE_TASK_ACTION_UNKNOWN,
        ),
    };
    // A creation (4698/106) whose definition we could read but that carries no trigger is an
    // on-demand-only task — it never runs on its own, so it is not persistence. Marked for
    // `check_scheduled_task_persistence` to suppress; an unreadable definition (empty content)
    // is left unmarked, so an uncertain creation still alerts. The update path (4702) has its
    // own gate and is not marked.
    if flag == FLAG_PERSISTENCE_TASK_ARTIFACT
        && !task.task_content.is_empty()
        && !xml::task_has_trigger(&task.task_content)
    {
        flags |= schema::FLAG_PERSISTENCE_TASK_TRIGGERLESS;
    }
    let event = persistence_file_open(task.pid, xml::task_leaf_name(&task.task_name), path, flags);
    BlockOutcome::Event { record_id, event }
}

// ── Event 4702 — scheduled task update (T1053.005 task-hijack) ───────────────

pub(crate) fn normalize_scheduled_task_update(block: &str) -> BlockOutcome {
    let Some(task) = xml::parse_scheduled_task_update_block(block) else {
        return BlockOutcome::Unparseable;
    };
    normalize_task(task, FLAG_PERSISTENCE_TASK_UPDATE_ARTIFACT)
}

/// A 4720 without a target user name is not usable — the alert message quotes
/// it as `comm`. Skip, advancing the cursor.
pub(crate) fn normalize_account_created(block: &str) -> BlockOutcome {
    let Some(account) = xml::parse_account_created_block(block) else {
        return BlockOutcome::Unparseable;
    };
    let record_id = account.record_id;
    let Some(target_name) = account.target_user_name else {
        return BlockOutcome::Filtered { record_id };
    };
    // TargetSid is preferred as `path` (the persistence artifact's canonical
    // identifier — survives an account rename). Falling back to the leaf name
    // reproduced as a placeholder path keeps the alert well-formed if the SID
    // is missing on some future Windows shape rather than dropping the event
    // outright.
    let sid = account
        .target_user_sid
        .unwrap_or_else(|| format!("(unknown-sid:{target_name})"));
    let event = persistence_file_open(
        account.pid,
        target_name,
        sid,
        FLAG_PERSISTENCE_ACCOUNT_ARTIFACT,
    );
    BlockOutcome::Event { record_id, event }
}

// ── Event 106 — TaskScheduler Operational "task registered" ─────────────────
//
// The `Microsoft-Windows-TaskScheduler/Operational` channel is Task Scheduler's
// "history" switch, and it is **off by default**: disabled, with no log file, on a
// Windows 11 25H2 client (lab, 2026-10-12, #786; Server not checked). Where an
// operator turned it on, it needs no `auditpol` interaction and complements the
// Security 4698 path whose `enable_scheduled_task_audit` may fail on a hardened
// host. Where it is off, this target sees nothing and the start-up channel check
// says so (`warn_about_disabled_channels`). When both channels
// are up, one registration yields a 4698 and a 106 carrying the same task and
// actions: both raw events are kept, and the rules layer reports the pair once
// (`RuleState`'s scheduled-task registration dedup, #422).

/// Same shape as a 4698 once the actions are known: a 106 carries no task XML,
/// so the definition is read back from the task's file and the result goes
/// through [`normalize_task`], placeholder and all. The first cut reported the
/// task *name* as the action path, and the rule printed it as an executable
/// (#422). A task already deleted by the time of the read, or one the sensor
/// may not read, is reported as action-unknown rather than dropped.
pub(crate) fn normalize_task_scheduler_op_registered(block: &str) -> BlockOutcome {
    let tasks_dir =
        std::env::var_os("SystemRoot").map(|root| Path::new(&root).join("System32").join("Tasks"));
    normalize_task_registered_from(block, tasks_dir.as_deref())
}

/// [`normalize_task_scheduler_op_registered`] with the Tasks directory passed
/// in, so tests can point it at a temporary tree.
pub(crate) fn normalize_task_registered_from(
    block: &str,
    tasks_dir: Option<&Path>,
) -> BlockOutcome {
    let Some(ev) = xml::parse_task_scheduler_op_registered_block(block) else {
        return BlockOutcome::Unparseable;
    };
    let task_content = tasks_dir
        .and_then(|dir| read_task_definition(dir, &ev.task_name))
        .unwrap_or_default();
    normalize_task(
        xml::ScheduledTaskEvent {
            record_id: ev.record_id,
            task_name: ev.task_name,
            task_content,
            pid: ev.pid,
        },
        FLAG_PERSISTENCE_TASK_ARTIFACT,
    )
}

/// Task `task_name`'s definition, read from `tasks_dir`
/// (`%SystemRoot%\System32\Tasks`, readable by SYSTEM and Administrators only,
/// as the agent runs). `None` when the name does not map to a safe path, the
/// file is gone or unreadable, or it exceeds [`xml::MAX_TASK_DEFINITION_BYTES`].
pub(crate) fn read_task_definition(tasks_dir: &Path, task_name: &str) -> Option<String> {
    let path = tasks_dir.join(xml::task_definition_relative_path(task_name)?);
    let mut bytes = Vec::new();
    let read = File::open(&path).and_then(|file| {
        file.take(xml::MAX_TASK_DEFINITION_BYTES + 1)
            .read_to_end(&mut bytes)
    });
    if let Err(error) = read {
        tracing::debug!(%error, path = %path.display(), "task definition read-back failed");
        return None;
    }
    if bytes.len() as u64 > xml::MAX_TASK_DEFINITION_BYTES {
        tracing::debug!(path = %path.display(), "task definition over the size cap, not parsed");
        return None;
    }
    Some(xml::decode_task_definition(&bytes))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use schema::{Event, FLAG_PERSISTENCE_TASK_ARTIFACT, FLAG_PERSISTENCE_TASK_UPDATE_ARTIFACT};

    use super::*;
    use crate::{
        targets::{BlockOutcome, persistence::normalize_task_registered_from},
        xml::{self},
    };

    /// Minimal 4698 block: only the fields `parse_scheduled_task_block` reads.
    fn block_4698(task_content_escaped: &str) -> String {
        format!(
            "<Event><System><EventID>4698</EventID><EventRecordID>42</EventRecordID></System><EventData><Data Name='TaskName'>\\HiddenTask</Data><Data Name='TaskContent'>{task_content_escaped}</Data><Data Name='ClientProcessId'>1234</Data></EventData></Event>"
        )
    }

    #[test]
    fn task_with_no_readable_action_is_still_reported() {
        let block = block_4698(
            "&lt;Task&gt;&lt;Actions&gt;&lt;ComHandler/&gt;&lt;/Actions&gt;&lt;/Task&gt;",
        );
        let BlockOutcome::Event {
            record_id: 42,
            event: Event::FileOpen(event),
        } = normalize_scheduled_task(&block)
        else {
            panic!("a 4698 must never be dropped (#422)");
        };
        assert_eq!(event.path, xml::TASK_ACTION_UNKNOWN);
        // No <Triggers> in this definition, so the sensor also marks it triggerless.
        assert_eq!(
            event.flags,
            FLAG_PERSISTENCE_TASK_ARTIFACT
                | schema::FLAG_PERSISTENCE_TASK_ACTION_UNKNOWN
                | schema::FLAG_PERSISTENCE_TASK_TRIGGERLESS
        );
        assert_eq!(event.meta.comm, "HiddenTask");
        assert_eq!(event.meta.pid, 1234);
    }

    #[test]
    fn task_with_several_actions_reports_all_of_them() {
        let block = block_4698(
            "&lt;Actions&gt;&lt;Exec&gt;&lt;Command&gt;a.exe&lt;/Command&gt;&lt;/Exec&gt;&lt;ComHandler&gt;&lt;ClassId&gt;{X}&lt;/ClassId&gt;&lt;/ComHandler&gt;&lt;/Actions&gt;",
        );
        let BlockOutcome::Event {
            record_id: 42,
            event: Event::FileOpen(event),
        } = normalize_scheduled_task(&block)
        else {
            panic!("expected a FileOpen event");
        };
        assert_eq!(event.path, "a.exe | com:{X}");
        // No <Triggers> in this definition, so the sensor also marks it triggerless.
        assert_eq!(
            event.flags,
            FLAG_PERSISTENCE_TASK_ARTIFACT | schema::FLAG_PERSISTENCE_TASK_TRIGGERLESS
        );
    }

    #[test]
    fn a_creation_with_a_trigger_is_not_marked_triggerless() {
        let block = block_4698(
            "&lt;Task&gt;&lt;Triggers&gt;&lt;TimeTrigger&gt;&lt;StartBoundary&gt;2096-01-01T23:59:00&lt;/StartBoundary&gt;&lt;/TimeTrigger&gt;&lt;/Triggers&gt;&lt;Actions&gt;&lt;Exec&gt;&lt;Command&gt;notepad.exe&lt;/Command&gt;&lt;/Exec&gt;&lt;/Actions&gt;&lt;/Task&gt;",
        );
        let BlockOutcome::Event {
            event: Event::FileOpen(event),
            ..
        } = normalize_scheduled_task(&block)
        else {
            panic!("expected a FileOpen event");
        };
        assert_eq!(event.flags, FLAG_PERSISTENCE_TASK_ARTIFACT);
        assert_eq!(event.flags & schema::FLAG_PERSISTENCE_TASK_TRIGGERLESS, 0);
    }

    #[test]
    fn a_triggerless_creation_is_marked() {
        // Register-ScheduledTask with no -Trigger (the benign-scheduled-task shape).
        let block = block_4698(
            "&lt;Task&gt;&lt;Triggers /&gt;&lt;Actions&gt;&lt;Exec&gt;&lt;Command&gt;cmd.exe&lt;/Command&gt;&lt;Arguments&gt;/c exit&lt;/Arguments&gt;&lt;/Exec&gt;&lt;/Actions&gt;&lt;/Task&gt;",
        );
        let BlockOutcome::Event {
            event: Event::FileOpen(event),
            ..
        } = normalize_scheduled_task(&block)
        else {
            panic!("expected a FileOpen event");
        };
        assert_eq!(
            event.flags,
            FLAG_PERSISTENCE_TASK_ARTIFACT | schema::FLAG_PERSISTENCE_TASK_TRIGGERLESS
        );
    }

    /// Minimal 4702 block: same fields as [`block_4698`], content in `TaskContentNew`.
    fn block_4702(task_content_escaped: &str) -> String {
        format!(
            "<Event><System><EventID>4702</EventID><EventRecordID>43</EventRecordID></System><EventData><Data Name='TaskName'>\\BackupTask</Data><Data Name='TaskContentNew'>{task_content_escaped}</Data><Data Name='ClientProcessId'>1234</Data></EventData></Event>"
        )
    }

    #[test]
    fn task_update_reports_every_action_not_only_the_first() {
        let block = block_4702(
            "&lt;Actions&gt;&lt;Exec&gt;&lt;Command&gt;C:\\legit\\backup.exe&lt;/Command&gt;&lt;/Exec&gt;&lt;Exec&gt;&lt;Command&gt;C:\\Users\\Public\\evil.exe&lt;/Command&gt;&lt;/Exec&gt;&lt;/Actions&gt;",
        );
        let BlockOutcome::Event {
            record_id: 43,
            event: Event::FileOpen(event),
        } = normalize_scheduled_task_update(&block)
        else {
            panic!("expected a FileOpen event");
        };
        assert_eq!(
            event.path,
            r"C:\legit\backup.exe | C:\Users\Public\evil.exe"
        );
        assert_eq!(event.flags, FLAG_PERSISTENCE_TASK_UPDATE_ARTIFACT);
        assert_eq!(event.meta.comm, "BackupTask");
    }

    #[test]
    fn task_update_with_no_readable_action_is_still_reported() {
        let block = block_4702(
            "&lt;Task&gt;&lt;Actions&gt;&lt;ComHandler/&gt;&lt;/Actions&gt;&lt;/Task&gt;",
        );
        let BlockOutcome::Event {
            record_id: 43,
            event: Event::FileOpen(event),
        } = normalize_scheduled_task_update(&block)
        else {
            panic!("an unreadable 4702 must be reported, not dropped");
        };
        assert_eq!(event.path, xml::TASK_ACTION_UNKNOWN);
        assert_eq!(
            event.flags,
            FLAG_PERSISTENCE_TASK_UPDATE_ARTIFACT | schema::FLAG_PERSISTENCE_TASK_ACTION_UNKNOWN
        );
    }

    /// Minimal TaskScheduler/Operational 106 block for task `task_name`.
    fn block_106(task_name: &str) -> String {
        format!(
            "<Event><System><EventID>106</EventID><EventRecordID>44</EventRecordID><Execution ProcessID='2124' ThreadID='1'/></System><EventData><Data Name='TaskName'>{task_name}</Data><Data Name='UserContext'>LAB\\victim</Data></EventData></Event>"
        )
    }

    /// Writes `content` as Task Scheduler does: UTF-16LE with a BOM.
    fn write_task_file(path: &Path, content: &str) {
        std::fs::create_dir_all(path.parent().expect("has a parent")).expect("mkdir");
        let mut bytes = vec![0xFF, 0xFE];
        bytes.extend(content.encode_utf16().flat_map(u16::to_le_bytes));
        std::fs::write(path, bytes).expect("write task file");
    }

    // Windows only: the task name's `\` separators are path separators only there.
    #[cfg(windows)]
    #[test]
    fn task_registration_106_reports_the_actions_read_back_from_the_task_file() {
        let tasks = tempfile::tempdir().expect("tempdir");
        write_task_file(
            &tasks.path().join("Folder").join("EvilTask"),
            r"<Task><Actions><Exec><Command>C:\Users\Public\evil.exe</Command><Arguments>-q</Arguments></Exec></Actions></Task>",
        );
        let block = block_106(r"\Folder\EvilTask");
        let BlockOutcome::Event {
            record_id: 44,
            event: Event::FileOpen(event),
        } = normalize_task_registered_from(&block, Some(tasks.path()))
        else {
            panic!("expected a FileOpen event");
        };
        assert_eq!(event.path, r"C:\Users\Public\evil.exe -q");
        // The read-back definition has no <Triggers>, so it is marked triggerless.
        assert_eq!(
            event.flags,
            FLAG_PERSISTENCE_TASK_ARTIFACT | schema::FLAG_PERSISTENCE_TASK_TRIGGERLESS
        );
        assert_eq!(event.meta.comm, "EvilTask");
    }

    #[test]
    fn task_registration_106_never_reports_the_task_name_as_an_action_path() {
        // Regression (#422): with no readable definition (task already deleted,
        // or an unsafe name) the path was the task name, printed as an executable.
        let tasks = tempfile::tempdir().expect("tempdir");
        for name in [r"\GoneTask", r"\..\outside"] {
            let block = block_106(name);
            let BlockOutcome::Event {
                record_id: 44,
                event: Event::FileOpen(event),
            } = normalize_task_registered_from(&block, Some(tasks.path()))
            else {
                panic!("a 106 must be reported, not dropped: {name}");
            };
            assert_eq!(event.path, xml::TASK_ACTION_UNKNOWN, "{name}");
            assert_eq!(
                event.flags,
                FLAG_PERSISTENCE_TASK_ARTIFACT | schema::FLAG_PERSISTENCE_TASK_ACTION_UNKNOWN
            );
        }
    }

    #[test]
    fn task_registration_106_over_the_size_cap_is_not_parsed() {
        let tasks = tempfile::tempdir().expect("tempdir");
        let padding = " ".repeat(usize::try_from(xml::MAX_TASK_DEFINITION_BYTES).unwrap());
        write_task_file(
            &tasks.path().join("Huge"),
            &format!(
                "<Task><Actions><Exec><Command>a.exe</Command></Exec></Actions>{padding}</Task>"
            ),
        );
        let BlockOutcome::Event {
            record_id: 44,
            event: Event::FileOpen(event),
        } = normalize_task_registered_from(&block_106(r"\Huge"), Some(tasks.path()))
        else {
            panic!("expected a FileOpen event");
        };
        assert_eq!(event.path, xml::TASK_ACTION_UNKNOWN);
    }
}
