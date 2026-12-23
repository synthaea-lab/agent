//! # rules
//!
//! Deterministic rule engine: hard-coded detections, one function per targeted ATT&CK
//! technique. Two categories, one module each:
//! - `stateless` — a single event evaluated at a time (`check_*`, `evaluate_*`);
//! - `state` — the correlation rules ([`RuleState`]: download followed by execution,
//!   web server → shell lineage, SELF-SPAWN, PARENT-SUSPECT, LOLBIN, BEACON), which
//!   need a sliding history of recent events.
//!
//! Migrated from `old/crates/synthaea-rules`; the false-positive exclusion lists carry
//! dated lab observations — treat them as data with provenance, not tunable noise.

mod amsi;
mod auth_state;
mod credfiles;
mod defender;
mod download_state;
mod drift_state;
mod egressdomain;
mod exclusions;
mod failure_join;
mod impact_state;
mod impactctx;
mod input_capture;
mod inventory;
mod ld_trust;
mod ldap;
mod lexical_path;
mod logon;
mod lsass;
mod memfd_state;
mod network_state;
mod ntlm;
mod osascript;
mod powershell_profile;
mod privesc;
mod proc_mem_state;
mod ptrace_state;
mod ransomware_join;
mod rdp;
mod recon;
mod registry_autostart;
mod remote_thread;
mod securitytool;
mod servicestop;
mod session;
mod settime;
mod signature_gate;
mod sliding;
mod staging;
mod startup_folder;
mod state;
mod stateless;
mod sudo;
mod task_registration;
mod taskbar_shortcut;
mod unitstop;
mod windows_image;
mod wmi_subscription;

// AMSI content rules (#282): the dispatcher for `AmsiContent` events.
pub use amsi::{evaluate_amsi_content, excerpt as amsi_excerpt};
// Defender tamper rules (#283): protection turned off, risky exclusions.
pub use defender::evaluate_defender_event;
// Diffed inventory records (#87): unconditional, see the module doc.
pub use inventory::{PACKAGE_CHANGE, evaluate_package_change};
// LDAP search rules (#364): the single-search dispatcher; the burst rule is
// `RuleState::on_ldap_search`.
pub use ldap::evaluate_ldap_search;
// NTLM rules (#364): Internet-bound authentication and weak versions.
pub use logon::LocalOffsetAt;
pub use ntlm::evaluate_ntlm_auth;
pub use ransomware_join::RansomwareJoin;
use schema::detection::Severity;
pub use securitytool::evaluate_rlimit;
pub use signature_gate::{ImageSignature, SignatureGatedAlert};
pub use state::RuleState;
#[cfg(test)]
pub(crate) use stateless::{
    check_account_creation_persistence, check_alternate_data_stream_write, check_base64_decode,
    check_btm_launch_item_persistence, check_doh_dot_connection, check_encoded_powershell,
    check_event_logging_disable_exec, check_kerberos_from_non_lsass, check_ld_preload_hijack,
    check_log_clear_exec, check_log_file_delete, check_masquerading, check_persistence_rename,
    check_persistence_write, check_proc_root_escape, check_recovery_inhibit,
    check_scheduled_task_persistence, check_scheduled_task_update_persistence,
    check_security_process_signal, check_service_install_persistence,
    check_service_unusual_outbound, check_systemd_service_persistence, check_truncated_cmdline,
};
// The contract is the two dispatchers — callers (agent) route every event
// through them. The individual checks are implementation detail, re-exported
// crate-internally for the tests under `src/tests/`.
pub use stateless::{
    evaluate_bpf_operation, evaluate_connect, evaluate_exec, evaluate_file_delete,
    evaluate_file_link, evaluate_file_open, evaluate_file_rename, evaluate_file_set_time,
    evaluate_kerberos_delegation_failure, evaluate_kernel_module, evaluate_log_cleared,
    evaluate_process_vm_write, evaluate_raw_volume_open, evaluate_signal,
};
pub use wmi_subscription::evaluate_wmi_binding;

/// A detection finding from a stateless or stateful rule. Carries the technique, an analyst-
/// facing severity and a message; it never triggers a response by itself.
#[derive(Debug, Clone)]
pub struct Alert {
    /// ATT&CK identifier of the detected technique.
    pub technique: &'static str,
    /// How seriously an analyst should take this finding, assigned per rule at the
    /// construction site (issue #615). It ranks and fuses findings (`verdict`); it
    /// is not a response trigger, and no destructive action may be gated on it.
    pub severity: Severity,
    /// Analyst-facing description of what was detected.
    pub message: String,
}

/// The write-intent predicate and its `O_*` constants now live in `schema`
/// (the one definition — see `schema::has_write_intent`'s doc for the history
/// of the five drifted copies). Re-exported so this crate's public surface is
/// unchanged: `agent`'s protected-resource monitoring (#71) calls it as
/// `rules::has_write_intent`.
pub use schema::has_write_intent;
#[cfg(test)]
pub(crate) use schema::{O_CREAT, O_WRONLY};

#[cfg(test)]
mod tests;
