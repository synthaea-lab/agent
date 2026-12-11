//! WMI-SUBSCRIPTION (T1546.003): a permanent WMI event consumer that runs code, bound to a
//! filter.

use schema::{WmiBindingEvent, detection::Severity};

use crate::evaluate_wmi_binding;

fn binding(consumer_class: &str) -> WmiBindingEvent {
    WmiBindingEvent {
        namespace: "//./root/subscription".into(),
        filter_name: "Updater".into(),
        consumer_class: consumer_class.into(),
        consumer_name: "Updater".into(),
        filter_query: Some("SELECT * FROM __InstanceModificationEvent WITHIN 60".into()),
        consumer_action: Some(r"C:\Users\Public\update.exe".into()),
        ..schema::fixtures::wmi_binding()
    }
}

#[test]
fn a_command_line_consumer_binding_alerts_high_naming_the_filter_and_what_it_runs() {
    let alerts = evaluate_wmi_binding(&binding("CommandLineEventConsumer"));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1546.003");
    assert_eq!(alerts[0].severity, Severity::High);
    for part in [
        "//./root/subscription",
        "filter Updater",
        "WITHIN 60",
        "CommandLineEventConsumer Updater",
        r"C:\Users\Public\update.exe",
    ] {
        assert!(
            alerts[0].message.contains(part),
            "{part} missing from {}",
            alerts[0].message
        );
    }
}

#[test]
fn a_script_consumer_binding_alerts_whatever_the_class_case() {
    for class in ["ActiveScriptEventConsumer", "activescripteventconsumer"] {
        assert_eq!(evaluate_wmi_binding(&binding(class)).len(), 1, "{class}");
    }
}

#[test]
fn a_consumer_that_runs_nothing_stays_quiet_whatever_its_name() {
    for class in [
        "NTEventLogEventConsumer",
        "LogFileEventConsumer",
        "SMTPEventConsumer",
        "CommandLineEventConsumerX",
    ] {
        assert!(evaluate_wmi_binding(&binding(class)).is_empty(), "{class}");
    }
}

#[test]
fn windows_own_event_log_binding_stays_quiet() {
    let scm = WmiBindingEvent {
        filter_name: "SCM Event Log Filter".into(),
        consumer_class: "NTEventLogEventConsumer".into(),
        consumer_name: "SCM Event Log Consumer".into(),
        filter_query: None,
        consumer_action: None,
        ..binding("NTEventLogEventConsumer")
    };
    assert!(evaluate_wmi_binding(&scm).is_empty());
}

#[test]
fn a_binding_whose_record_carried_no_query_or_action_still_alerts() {
    let bare = WmiBindingEvent {
        filter_query: None,
        consumer_action: None,
        ..binding("CommandLineEventConsumer")
    };
    let alerts = evaluate_wmi_binding(&bare);
    assert!(alerts[0].message.contains("query unknown"));
    assert!(alerts[0].message.contains("action unknown"));
}
