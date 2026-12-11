//! WMI-SUBSCRIPTION (T1546.003), over the ETW sensor's [`schema::WmiBindingEvent`]: a
//! permanent WMI event consumer that runs code, bound to an event filter. The WMI service then
//! runs it, as SYSTEM, every time the filter's event happens, across reboots, with nothing in
//! any autostart file or key.
//!
//! The consumer's class decides, never its name: only `CommandLineEventConsumer` (a command
//! line) and `ActiveScriptEventConsumer` (`VBScript` or `JScript`) run code. The other standard
//! consumers write an event log entry, a log file line or a mail, and Windows itself binds one
//! of them, `SCM Event Log Consumer` (an `NTEventLogEventConsumer`), at every start of the WMI
//! service. A name would be an exclusion an attacker can copy; a class that runs nothing cannot
//! run their payload.
//!
//! Windows logs a binding when it is created and again each time the WMI service starts, so a
//! binding that survives a reboot is reported again: still in place, still worth a look. The
//! record names the WMI service, not the client that created the binding, so the finding's
//! entity is the service's `svchost.exe`: the alert is the lead, the client is not in it.

use schema::{WmiBindingEvent, detection::Severity};

use crate::Alert;

/// Named constant: `tools/attack-coverage.py` reads a technique from a string constant.
const WMI_EVENT_SUBSCRIPTION_TECHNIQUE: &str = "T1546.003";

/// The consumer classes that run code, lowercase.
const CODE_RUNNING_CONSUMERS: [&str; 2] = ["commandlineeventconsumer", "activescripteventconsumer"];

/// Reports a binding whose consumer runs code: High, since the WMI service runs it as SYSTEM.
#[must_use]
pub fn evaluate_wmi_binding(event: &WmiBindingEvent) -> Vec<Alert> {
    check_code_running_binding(event).into_iter().collect()
}

fn check_code_running_binding(event: &WmiBindingEvent) -> Option<Alert> {
    let class = event.consumer_class.to_ascii_lowercase();
    if !CODE_RUNNING_CONSUMERS.contains(&class.as_str()) {
        return None;
    }
    Some(Alert {
        technique: WMI_EVENT_SUBSCRIPTION_TECHNIQUE,
        severity: Severity::High,
        message: format!(
            "WMI event subscription bound in {}: filter {} ({}) runs {} {}: {}",
            event.namespace,
            event.filter_name,
            event.filter_query.as_deref().unwrap_or("query unknown"),
            event.consumer_class,
            event.consumer_name,
            event.consumer_action.as_deref().unwrap_or("action unknown"),
        ),
    })
}
