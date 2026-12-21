//! Stateless rules: a single event is enough to decide — no history, no state.
//!
//! One module per ATT&CK tactic (or, for the two large defense-evasion families,
//! per technique); this module holds the per-event-type dispatchers that run them.

mod command_and_control;
mod credential_access;
mod defense_evasion;
mod execution;
mod impact;
mod impair_defenses;
mod indicator_removal;
mod initial_access;
mod links;
mod persistence;
mod privilege_escalation;

pub(crate) use command_and_control::{check_doh_dot_connection, check_service_unusual_outbound};
pub(crate) use credential_access::check_kerberos_from_non_lsass;
pub use credential_access::evaluate_kerberos_delegation_failure;
pub(crate) use defense_evasion::{
    check_alternate_data_stream_write, check_masquerading, check_space_after_filename,
    check_truncated_cmdline,
};
pub use defense_evasion::{evaluate_process_vm_write, evaluate_raw_volume_open};
pub(crate) use execution::{
    check_base64_decode, check_encoded_powershell, image_is_package_manager,
};
pub(crate) use impact::check_recovery_inhibit;
pub(crate) use impair_defenses::{
    check_agent_pin_removed, check_apparmor_profile_removed, check_event_logging_disable_exec,
    check_security_process_signal, check_signal_events_lost, check_tool_moved_out,
};
pub(crate) use indicator_removal::{
    check_log_clear_exec, check_log_file_delete, is_initramfs_builder, is_initramfs_staging_path,
    is_package_manager_comm,
};
pub use indicator_removal::{evaluate_file_set_time, evaluate_log_cleared};
pub(crate) use initial_access::check_service_write_outside_datadir;
pub(crate) use links::{
    check_link_credential, check_link_into_persistence, check_link_to_persistence,
};
pub(crate) use persistence::{
    check_account_creation_persistence, check_btm_launch_item_persistence,
    check_package_manager_plugin_location, check_persistence_rename, check_persistence_write,
    check_scheduled_task_persistence, check_scheduled_task_update_persistence,
    check_service_install_persistence, check_systemd_service_persistence,
};
pub use persistence::{evaluate_bpf_operation, evaluate_kernel_module};
pub(crate) use privilege_escalation::{
    check_ld_preload_hijack, check_parent_pid_spoof, check_proc_root_escape,
    is_legitimate_reparenting_service,
};
use schema::{ConnectEvent, ExecEvent, FileOpenEvent};

use crate::Alert;

/// Evaluates all stateless rules applicable to an `ExecEvent`. Four exec rules are not
/// among them because they need correlation state and run from
/// [`crate::RuleState::on_exec`] instead: T1620 memfd-exec
/// (`MemfdState::check_memfd_exec`, #497), T1059.004 base64-decode, which gates on the
/// process's package-manager lineage (`RuleState::check_base64_decode`), T1134.004
/// parent-PID spoofing, which gates on the true creator's image to exclude legitimate
/// reparenting (`RuleState::check_parent_pid_spoof`, #91), and T1027.010, a command line not
/// captured whole, which spares an initramfs build's own execs (`RuleState::check_truncated_cmdline`).
#[must_use]
pub fn evaluate_exec(event: &ExecEvent) -> Vec<Alert> {
    check_encoded_powershell(event)
        .into_iter()
        .chain(check_masquerading(event))
        .chain(check_space_after_filename(event))
        .chain(check_recovery_inhibit(event))
        .chain(check_package_manager_plugin_location(event))
        .chain(check_log_clear_exec(event))
        .chain(check_event_logging_disable_exec(event))
        .chain(crate::osascript::check_osascript_password_prompt(event))
        .chain(crate::securitytool::check_security_tool_stop(event))
        .chain(crate::securitytool::check_security_tool_throttle(event))
        .collect()
}

/// Evaluates all stateless rules applicable to a `FileOpenEvent`. T1053.005
/// creation ([`check_scheduled_task_persistence`]) is not among them: one
/// registration arrives twice (4698 and 106), so `RuleState::on_file_open`
/// reports it, deduplicated (#422). Neither is T1190
/// ([`check_service_write_outside_datadir`]): it needs the pid's process name,
/// which only `RuleState` can resolve (#498 review). Nor is a write to a persistence path
/// ([`check_persistence_write`]): it is gated on the writer's package-manager lineage, which
/// only `RuleState` records. Nor is T1564.004 ([`check_alternate_data_stream_write`]): its
/// Explorer exclusion is gated on the writer's image, which only `RuleState` knows.
#[must_use]
pub fn evaluate_file_open(event: &FileOpenEvent) -> Vec<Alert> {
    check_proc_root_escape(event)
        .into_iter()
        .chain(check_scheduled_task_update_persistence(event))
        .chain(check_service_install_persistence(event))
        .chain(check_account_creation_persistence(event))
        .chain(check_systemd_service_persistence(event))
        .chain(check_btm_launch_item_persistence(event))
        .chain(crate::securitytool::check_security_tool_cgroup_write(event))
        .chain(check_apparmor_profile_removed(event))
        .collect()
}

/// Evaluates all stateless rules applicable to a `FileDeleteEvent`.
#[must_use]
pub fn evaluate_file_delete(event: &schema::FileDeleteEvent) -> Vec<Alert> {
    check_log_file_delete(event)
        .into_iter()
        .chain(check_agent_pin_removed(event))
        .collect()
}

/// Evaluates all stateless rules applicable to a `FileRenameEvent`. The ransomware rename
/// burst (T1486) needs history and runs from [`crate::RuleState::on_file_rename`].
#[must_use]
pub fn evaluate_file_rename(event: &schema::FileRenameEvent) -> Vec<Alert> {
    check_persistence_rename(event).into_iter().collect()
}

/// Evaluates all stateless rules applicable to a `FileLinkEvent` (schema v76): a link to a
/// credential file, and a link in a staging directory to a persistence file. A link made into a
/// persistence location or a system binary directory is not among them: like a write to one
/// ([`check_persistence_write`]), it is gated on the creator's package-manager lineage, which
/// only [`crate::RuleState::on_file_link`] can resolve.
#[must_use]
pub fn evaluate_file_link(event: &schema::FileLinkEvent) -> Vec<Alert> {
    check_link_credential(event)
        .into_iter()
        .chain(check_link_to_persistence(event))
        .collect()
}

/// Evaluates all stateless rules applicable to a `SignalEvent`.
#[must_use]
pub fn evaluate_signal(event: &schema::SignalEvent) -> Vec<Alert> {
    check_security_process_signal(event)
        .into_iter()
        .chain(check_signal_events_lost(event))
        .chain(check_tool_moved_out(event))
        .collect()
}

/// Evaluates all stateless rules applicable to a `ConnectEvent`.
#[must_use]
pub fn evaluate_connect(event: &ConnectEvent) -> Vec<Alert> {
    check_service_unusual_outbound(event)
        .into_iter()
        .chain(check_doh_dot_connection(event))
        .chain(check_kerberos_from_non_lsass(event))
        .collect()
}
