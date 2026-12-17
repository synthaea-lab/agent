//! Registry autostart locations: RUN-KEY (T1547.001), WINLOGON-HELPER (T1547.004),
//! IFEO-DEBUGGER (T1546.012, T1546.008 on a logon-screen accessibility program), the other
//! autostart locations, COM-HIJACK (T1546.015) and FILE-ASSOCIATION (T1546.001).

use schema::{RegistryKey, RegistrySetEvent, detection::Severity};

use super::*;
use crate::{Alert, registry_autostart::AUTOSTART_ALERT_WINDOW_NS};

const SECOND_NS: u64 = 1_000_000_000;
const WRITER_PID: u32 = 3584;
const REG_EXE: &str = r"C:\Windows\System32\reg.exe";
const USER_RUN: &str = r"HKU\S-1-5-21-3644723679-829971130-2971406760-1001\Software\Microsoft\Windows\CurrentVersion\Run";
const MACHINE_RUN_ONCE: &str = r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce";

/// A write of `value_name` under `key` by `WRITER_PID` at `at_ns`.
fn write_under(key: RegistryKey, value_name: &str, at_ns: u64) -> RegistrySetEvent {
    RegistrySetEvent {
        meta: EventMeta {
            pid: WRITER_PID,
            comm: "reg.exe".to_string(),
            timestamp_ns: at_ns,
            ..meta()
        },
        key,
        value_name: value_name.to_string(),
        data_type: 1,
        ..schema::fixtures::registry_set()
    }
}

fn resolved(path: &str) -> RegistryKey {
    RegistryKey::Resolved {
        path: path.to_string(),
    }
}

fn unresolved(relative_name: &str) -> RegistryKey {
    RegistryKey::Unresolved {
        relative_name: relative_name.to_string(),
    }
}

/// A state in which `WRITER_PID` was exec'd from `reg.exe`.
fn state_with_writer() -> RuleState {
    let mut state = RuleState::new();
    state.on_exec(&ExecEvent {
        image_path: REG_EXE.to_string(),
        ..exec_event_win(WRITER_PID, 4, "reg.exe", "", 0)
    });
    state
}

#[test]
fn a_value_set_under_a_user_run_key_alerts_medium_naming_the_key_value_and_writer() {
    let mut state = state_with_writer();
    let alerts = state.on_registry_set(&write_under(resolved(USER_RUN), "Updater", 0));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1547.001");
    assert_eq!(alerts[0].severity, Severity::Medium);
    for part in ["value Updater", USER_RUN, REG_EXE, "pid=3584"] {
        assert!(
            alerts[0].message.contains(part),
            "{part} missing from {}",
            alerts[0].message
        );
    }
}

#[test]
fn every_autostart_key_form_alerts_whatever_its_hive_view_and_case() {
    for key in [
        resolved(MACHINE_RUN_ONCE),
        resolved(r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"),
        resolved(r"HKLM\SOFTWARE\MICROSOFT\WINDOWS\CURRENTVERSION\RUNSERVICESONCE"),
        resolved(r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnceEx\0001"),
        resolved(r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run"),
        unresolved(r"Software\Microsoft\Windows\CurrentVersion\Run"),
    ] {
        let mut state = RuleState::new();
        let alerts = state.on_registry_set(&write_under(key.clone(), "Updater", 0));
        assert_eq!(alerts.len(), 1, "{key:?} raised {alerts:?}");
    }
}

#[test]
fn a_value_set_under_a_key_that_starts_nothing_stays_quiet() {
    for key in [
        resolved(r"HKU\S-1-5-21-1\Software\SynthaeaScenario"),
        resolved(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Runtime"),
        resolved(r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Sub"),
        resolved(r"HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnceEx"),
        resolved(r"HKLM\Software\Vendor\Run"),
        unresolved(""),
    ] {
        let mut state = RuleState::new();
        assert!(
            state
                .on_registry_set(&write_under(key.clone(), "Updater", 0))
                .is_empty(),
            "{key:?} alerted"
        );
    }
}

#[test]
fn the_default_value_is_named_as_such() {
    let mut state = RuleState::new();
    let alerts = state.on_registry_set(&write_under(resolved(USER_RUN), "", 0));
    assert!(alerts[0].message.contains("value (Default)"));
}

#[test]
fn a_writer_unknown_to_the_state_is_named_unknown_and_still_alerts() {
    let mut state = RuleState::new();
    let alerts = state.on_registry_set(&write_under(resolved(USER_RUN), "Updater", 0));
    assert!(alerts[0].message.contains("image=unknown"));
}

#[test]
fn the_same_value_set_again_within_the_window_alerts_once() {
    let mut state = state_with_writer();
    let first = state.on_registry_set(&write_under(resolved(USER_RUN), "Updater", 0));
    let again = state.on_registry_set(&write_under(resolved(USER_RUN), "UPDATER", 10 * SECOND_NS));
    assert_eq!(first.len(), 1);
    assert!(again.is_empty());
}

#[test]
fn the_same_value_set_again_after_the_window_alerts_again() {
    let mut state = state_with_writer();
    state.on_registry_set(&write_under(resolved(USER_RUN), "Updater", 0));
    let later = state.on_registry_set(&write_under(
        resolved(USER_RUN),
        "Updater",
        AUTOSTART_ALERT_WINDOW_NS + SECOND_NS,
    ));
    assert_eq!(later.len(), 1);
}

#[test]
fn distinct_values_from_one_writer_each_alert() {
    let mut state = state_with_writer();
    let first = state.on_registry_set(&write_under(resolved(USER_RUN), "Updater", 0));
    let second = state.on_registry_set(&write_under(resolved(MACHINE_RUN_ONCE), "Updater", 0));
    let third = state.on_registry_set(&write_under(resolved(USER_RUN), "Other", 0));
    assert_eq!(first.len() + second.len() + third.len(), 3);
}

const MACHINE_WINLOGON: &str = r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
const IFEO: &str =
    r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options";

/// The single alert a fresh state raises for `value_name` set under `key`.
fn single_alert(key: &str, value_name: &str) -> Alert {
    let mut state = state_with_writer();
    let mut alerts = state.on_registry_set(&write_under(resolved(key), value_name, 0));
    assert_eq!(alerts.len(), 1, r"{key}\{value_name} raised {alerts:?}");
    alerts.remove(0)
}

#[test]
fn the_winlogon_shell_or_userinit_value_alerts_winlogon_helper_medium() {
    for (key, value) in [
        (MACHINE_WINLOGON, "Shell"),
        (MACHINE_WINLOGON, "Userinit"),
        (
            r"HKU\S-1-5-21-1\Software\Microsoft\Windows NT\CurrentVersion\Winlogon",
            "shell",
        ),
        (
            r"HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Winlogon",
            "USERINIT",
        ),
    ] {
        let alert = single_alert(key, value);
        assert_eq!(alert.technique, "T1547.004");
        assert_eq!(alert.severity, Severity::Medium);
        assert!(
            alert.message.contains("Winlogon logon program"),
            "{}",
            alert.message
        );
    }
}

#[test]
fn a_winlogon_notification_package_value_alerts_winlogon_helper() {
    let alert = single_alert(&format!(r"{MACHINE_WINLOGON}\Notify\backdoor"), "DllName");
    assert_eq!(alert.technique, "T1547.004");
}

#[test]
fn the_other_winlogon_values_stay_quiet() {
    let mut state = state_with_writer();
    for value in ["AutoAdminLogon", "LastUsedUsername", "DefaultUserName", ""] {
        assert!(
            state
                .on_registry_set(&write_under(resolved(MACHINE_WINLOGON), value, 0))
                .is_empty(),
            "Winlogon {value} alerted"
        );
    }
}

#[test]
fn an_image_file_execution_debugger_alerts_ifeo_injection_medium() {
    for key in [
        format!(r"{IFEO}\notepad.exe"),
        r"HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\MsMpEng.exe".to_string(),
    ] {
        let alert = single_alert(&key, "Debugger");
        assert_eq!(alert.technique, "T1546.012");
        assert_eq!(alert.severity, Severity::Medium);
        assert!(alert.message.contains("image file execution debugger"), "{}", alert.message);
    }
}

#[test]
fn a_silent_process_exit_monitor_alerts_ifeo_injection() {
    let alert = single_alert(
        r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe",
        "MonitorProcess",
    );
    assert_eq!(alert.technique, "T1546.012");
}

#[test]
fn a_debugger_on_a_logon_screen_accessibility_program_alerts_accessibility_features_high() {
    for program in [
        "sethc.exe",
        "Utilman.exe",
        "osk.exe",
        "magnify.exe",
        "narrator.exe",
        "DisplaySwitch.exe",
        "AtBroker.exe",
    ] {
        let alert = single_alert(&format!(r"{IFEO}\{program}"), "Debugger");
        assert_eq!(alert.technique, "T1546.008", "{program}");
        assert_eq!(alert.severity, Severity::High, "{program}");
    }
}

#[test]
fn the_other_image_file_execution_values_and_keys_stay_quiet() {
    let mut state = state_with_writer();
    for (key, value) in [
        (format!(r"{IFEO}\notepad.exe"), "GlobalFlag"),
        (format!(r"{IFEO}\notepad.exe"), "MitigationOptions"),
        (IFEO.to_string(), "Debugger"),
        (format!(r"{IFEO}\notepad.exe\PerfOptions"), "Debugger"),
        (
            r"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\notepad.exe"
                .to_string(),
            "ReportingMode",
        ),
    ] {
        assert!(
            state
                .on_registry_set(&write_under(resolved(&key), value, 0))
                .is_empty(),
            r"{key}\{value} alerted"
        );
    }
}

const MACHINE_CONTROL: &str = r"HKLM\SYSTEM\ControlSet001\Control";
const MACHINE_SOFTWARE: &str = r"HKLM\SOFTWARE\Microsoft";

#[test]
fn every_other_autostart_location_alerts_with_its_own_technique_and_severity() {
    for (key, value, technique, severity) in [
        (
            format!(r"{MACHINE_CONTROL}\Session Manager"),
            "BootExecute",
            "T1547.001",
            Severity::Medium,
        ),
        (
            format!(r"{MACHINE_SOFTWARE}\Windows NT\CurrentVersion\Windows"),
            "AppInit_DLLs",
            "T1546.010",
            Severity::Medium,
        ),
        (
            format!(r"{MACHINE_SOFTWARE}\Windows NT\CurrentVersion\Windows"),
            "LoadAppInit_DLLs",
            "T1546.010",
            Severity::Medium,
        ),
        (
            format!(r"{MACHINE_CONTROL}\Session Manager\AppCertDlls"),
            "payload",
            "T1546.009",
            Severity::Medium,
        ),
        (
            format!(r"{MACHINE_CONTROL}\Lsa"),
            "Authentication Packages",
            "T1547.002",
            Severity::High,
        ),
        (
            format!(r"{MACHINE_CONTROL}\Lsa"),
            "Security Packages",
            "T1547.005",
            Severity::High,
        ),
        (
            format!(r"{MACHINE_CONTROL}\Lsa\OSConfig"),
            "Security Packages",
            "T1547.005",
            Severity::High,
        ),
        (
            format!(r"{MACHINE_CONTROL}\Lsa"),
            "Notification Packages",
            "T1556.002",
            Severity::High,
        ),
        (
            format!(r"{MACHINE_SOFTWARE}\NetSh"),
            "helper",
            "T1546.007",
            Severity::Medium,
        ),
        (
            r"HKU\S-1-5-21-1\Control Panel\Desktop".to_string(),
            "SCRNSAVE.EXE",
            "T1546.002",
            Severity::Medium,
        ),
        (
            format!(
                r"{MACHINE_SOFTWARE}\Active Setup\Installed Components\{{00000000-0000-0000-0000-000000000001}}"
            ),
            "StubPath",
            "T1547.014",
            Severity::Medium,
        ),
        (
            format!(r"{MACHINE_CONTROL}\Print\Monitors\Synthaea"),
            "Driver",
            "T1547.010",
            Severity::Medium,
        ),
        (
            r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\Synthaea".to_string(),
            "DllName",
            "T1547.003",
            Severity::Medium,
        ),
        (
            r"HKU\S-1-5-21-1\Environment".to_string(),
            "UserInitMprLogonScript",
            "T1037.001",
            Severity::Medium,
        ),
        (
            format!(r"{MACHINE_CONTROL}\Print\Environments\Windows x64\Print Processors\Synthaea"),
            "Driver",
            "T1547.012",
            Severity::Medium,
        ),
        (
            format!(
                r"{MACHINE_SOFTWARE}\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\{{00000000-0000-0000-0000-000000000001}}"
            ),
            "DatabasePath",
            "T1546.011",
            Severity::Medium,
        ),
        (
            format!(
                r"{MACHINE_SOFTWARE}\Windows NT\CurrentVersion\AppCompatFlags\Custom\notepad.exe"
            ),
            "{00000000-0000-0000-0000-000000000001}.sdb",
            "T1546.011",
            Severity::Medium,
        ),
        (
            r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
                .to_string(),
            "Startup",
            "T1547.001",
            Severity::Medium,
        ),
        (
            format!(r"{MACHINE_SOFTWARE}\Windows\CurrentVersion\Explorer\User Shell Folders"),
            "Common Startup",
            "T1547.001",
            Severity::Medium,
        ),
    ] {
        let alert = single_alert(&key, value);
        assert_eq!(alert.technique, technique, r"{key}\{value}");
        assert_eq!(alert.severity, severity, r"{key}\{value}");
    }
}

#[test]
fn the_configuration_values_beside_the_other_autostart_locations_stay_quiet() {
    let mut state = state_with_writer();
    for (key, value) in [
        (
            format!(r"{MACHINE_CONTROL}\Session Manager"),
            "PendingFileRenameOperations",
        ),
        (
            format!(r"{MACHINE_SOFTWARE}\Windows NT\CurrentVersion\Windows"),
            "Device",
        ),
        (format!(r"{MACHINE_CONTROL}\Lsa"), "LimitBlankPasswordUse"),
        (
            format!(r"{MACHINE_CONTROL}\Lsa\MSV1_0"),
            "Authentication Packages",
        ),
        (
            r"HKU\S-1-5-21-1\Control Panel\Desktop".to_string(),
            "Wallpaper",
        ),
        (
            r"HKU\S-1-5-21-1\Control Panel\Desktop".to_string(),
            "ScreenSaveActive",
        ),
        (
            format!(r"{MACHINE_SOFTWARE}\Active Setup\Installed Components\{{1}}"),
            "Version",
        ),
        (
            format!(r"{MACHINE_SOFTWARE}\Active Setup\Installed Components"),
            "StubPath",
        ),
        (
            format!(r"{MACHINE_CONTROL}\Print\Monitors\Synthaea"),
            "Ports",
        ),
        (
            r"HKLM\SYSTEM\CurrentControlSet\Services\W32Time\TimeProviders\NtpClient".to_string(),
            "Enabled",
        ),
        (format!(r"{MACHINE_SOFTWARE}\NetSh\Sub"), "helper"),
        (r"HKU\S-1-5-21-1\Environment".to_string(), "Path"),
        (
            format!(r"{MACHINE_CONTROL}\Session Manager\Environment"),
            "Path",
        ),
        (
            format!(r"{MACHINE_CONTROL}\Print\Environments\Windows x64\Print Processors\winprint"),
            "Datatypes",
        ),
        (
            format!(
                r"{MACHINE_SOFTWARE}\Windows NT\CurrentVersion\AppCompatFlags\InstalledSDB\{{1}}"
            ),
            "DatabaseDescription",
        ),
        (
            format!(r"{MACHINE_SOFTWARE}\Windows NT\CurrentVersion\AppCompatFlags\Layers"),
            r"C:\app.exe",
        ),
        (
            r"HKU\S-1-5-21-1\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders"
                .to_string(),
            "Personal",
        ),
    ] {
        assert!(
            state
                .on_registry_set(&write_under(resolved(&key), value, 0))
                .is_empty(),
            r"{key}\{value} alerted"
        );
    }
}

const USER_CLASSES: &str = r"HKU\S-1-5-21-3644723679-829971130-2971406760-1001_Classes";
const SCENARIO_CLASS: &str = r"CLSID\{5A7F1E52-0D1B-4C59-9E1D-5C3E1A0B7E15}";

#[test]
fn a_per_user_com_server_alerts_com_hijacking_medium_naming_the_key_and_writer() {
    let key = format!(r"{USER_CLASSES}\{SCENARIO_CLASS}\InprocServer32");
    let mut state = state_with_writer();
    let alerts = state.on_registry_set(&write_under(resolved(&key), "", 0));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1546.015");
    assert_eq!(alerts[0].severity, Severity::Medium);
    for part in ["value (Default)", &key, REG_EXE] {
        assert!(
            alerts[0].message.contains(part),
            "{part} missing from {}",
            alerts[0].message
        );
    }
}

#[test]
fn every_per_user_com_server_and_redirection_alerts_com_hijacking_in_either_name_of_the_hive() {
    for key in [
        format!(r"{USER_CLASSES}\{SCENARIO_CLASS}\LocalServer32"),
        format!(r"{USER_CLASSES}\{SCENARIO_CLASS}\InprocHandler32"),
        format!(r"{USER_CLASSES}\{SCENARIO_CLASS}\TreatAs"),
        format!(r"{USER_CLASSES}\Wow6432Node\{SCENARIO_CLASS}\InprocServer32"),
        format!(r"HKU\S-1-5-21-1\Software\Classes\{SCENARIO_CLASS}\INPROCSERVER32"),
    ] {
        assert_eq!(
            single_alert(&key, "").technique,
            "T1546.015",
            "{key} is not COM hijacking"
        );
    }
}

#[test]
fn a_com_class_registered_for_the_machine_stays_quiet() {
    for key in [
        format!(r"HKLM\SOFTWARE\Classes\{SCENARIO_CLASS}\InprocServer32"),
        format!(r"HKLM\SOFTWARE\Classes\Wow6432Node\{SCENARIO_CLASS}\LocalServer32"),
        format!(r"HKLM\SOFTWARE\WOW6432Node\Classes\{SCENARIO_CLASS}\TreatAs"),
    ] {
        let mut state = RuleState::new();
        assert!(
            state
                .on_registry_set(&write_under(resolved(&key), "", 0))
                .is_empty(),
            "{key} alerted"
        );
    }
}

#[test]
fn a_com_class_key_whose_hive_the_sensor_did_not_see_stays_quiet() {
    let mut state = RuleState::new();
    let key = unresolved(&format!(
        r"Software\Classes\{SCENARIO_CLASS}\InprocServer32"
    ));
    assert!(state.on_registry_set(&write_under(key, "", 0)).is_empty());
}

#[test]
fn the_other_values_of_a_per_user_com_class_stay_quiet() {
    for (key, value) in [
        (
            format!(r"{USER_CLASSES}\{SCENARIO_CLASS}\InprocServer32"),
            "ThreadingModel",
        ),
        (format!(r"{USER_CLASSES}\{SCENARIO_CLASS}"), ""),
        (format!(r"{USER_CLASSES}\{SCENARIO_CLASS}\ProgID"), ""),
        (
            format!(r"{USER_CLASSES}\Synthaea.Scenario\InprocServer32"),
            "",
        ),
    ] {
        let mut state = RuleState::new();
        assert!(
            state
                .on_registry_set(&write_under(resolved(&key), value, 0))
                .is_empty(),
            r"{key}\{value} alerted"
        );
    }
}

const SERVICES: &str = r"HKLM\SYSTEM\CurrentControlSet\Services";

#[test]
fn a_service_program_or_dll_written_into_its_key_alerts_service_registry_medium() {
    for (key, value, kind) in [
        (
            format!(r"{SERVICES}\Spooler"),
            "ImagePath",
            "service image path",
        ),
        (
            r"HKLM\SYSTEM\ControlSet001\Services\wuauserv".to_string(),
            "FailureCommand",
            "service failure command",
        ),
        (
            format!(r"{SERVICES}\IKEEXT\Parameters"),
            "ServiceDll",
            "service DLL",
        ),
        (format!(r"{SERVICES}\IKEEXT"), "ServiceDll", "service DLL"),
        (
            r"SYSTEM\CurrentControlSet\Services\Spooler".to_string(),
            "imagepath",
            "service image path",
        ),
    ] {
        let alert = single_alert(&key, value);
        assert_eq!(alert.technique, "T1574.011", r"{key}\{value}");
        assert_eq!(alert.severity, Severity::Medium, r"{key}\{value}");
        assert!(alert.message.contains(kind), "{}", alert.message);
    }
}

#[test]
fn a_service_write_whose_key_names_only_the_service_stays_quiet() {
    // The SCM's own writes, through the `Services` handle it opened at boot.
    let mut state = state_with_writer();
    for value in ["ImagePath", "ServiceDll", "FailureCommand"] {
        assert!(
            state
                .on_registry_set(&write_under(unresolved("SynthaeaDemoSvc"), value, 0))
                .is_empty(),
            "{value} alerted"
        );
    }
}

#[test]
fn the_other_values_and_keys_of_a_service_stay_quiet() {
    let mut state = state_with_writer();
    for (key, value) in [
        (format!(r"{SERVICES}\BITS"), "Start"),
        (format!(r"{SERVICES}\WinDefend\Security"), "Security"),
        (format!(r"{SERVICES}\Spooler"), "FailureActions"),
        (format!(r"{SERVICES}\IKEEXT\Parameters"), "ServiceMain"),
        (format!(r"{SERVICES}\Spooler\Performance"), "ImagePath"),
        (SERVICES.to_string(), "ImagePath"),
    ] {
        assert!(
            state
                .on_registry_set(&write_under(resolved(&key), value, 0))
                .is_empty(),
            r"{key}\{value} alerted"
        );
    }
}

const SERVICING_STACK_WORKER: &str = r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_31bf3856ad364e35_10.0.26100.8872_none_a4fce299776b787f\TiWorker.exe";

/// The alerts a write of `value_name` under `key` raises when `image` wrote it.
fn alerts_from_writer(image: &str, key: &str, value_name: &str) -> Vec<Alert> {
    let mut state = RuleState::new();
    state.on_exec(&ExecEvent {
        image_path: image.to_string(),
        ..exec_event_win(WRITER_PID, 4, "TiWorker.exe", "", 0)
    });
    state.on_registry_set(&write_under(resolved(key), value_name, 0))
}

#[test]
fn the_servicing_stack_installing_a_service_stays_quiet() {
    for (key, value) in [
        (format!(r"{SERVICES}\LPDSVC"), "ImagePath"),
        (format!(r"{SERVICES}\LPDSVC\Parameters"), "ServiceDll"),
    ] {
        assert!(
            alerts_from_writer(SERVICING_STACK_WORKER, &key, value).is_empty(),
            r"{key}\{value} alerted"
        );
    }
}

#[test]
fn the_servicing_stack_writing_another_autostart_location_still_alerts() {
    let alerts = alerts_from_writer(SERVICING_STACK_WORKER, USER_RUN, "Updater");
    assert_eq!(alerts.len(), 1);
}

#[test]
fn a_servicing_worker_name_outside_the_servicing_stack_directory_still_alerts() {
    for image in [
        r"C:\Windows\Temp\TiWorker.exe",
        r"C:\Windows\WinSxS\TiWorker.exe",
        r"C:\Windows\WinSxS\amd64_microsoft-windows-payload_31bf3856ad364e35_1.0.0.0_none_0\TiWorker.exe",
        r"C:\Windows\WinSxS\amd64_microsoft-windows-servicingstack_1\sub\TiWorker.exe",
        r"\\host\c$\Windows\WinSxS\amd64_microsoft-windows-servicingstack_1\TiWorker.exe",
    ] {
        let alerts = alerts_from_writer(image, &format!(r"{SERVICES}\Spooler"), "ImagePath");
        assert_eq!(alerts.len(), 1, "{image} left out");
    }
}

#[test]
fn a_service_write_by_an_unknown_writer_still_alerts() {
    let mut state = RuleState::new();
    let alerts = state.on_registry_set(&write_under(
        resolved(&format!(r"{SERVICES}\Spooler")),
        "ImagePath",
        0,
    ));
    assert_eq!(alerts.len(), 1);
}

const SCENARIO_VERB_COMMAND: &str = r"synthaea.scenariofile\shell\open\command";

/// Whether a fresh state stays quiet on `value_name` set under `key`.
fn stays_quiet(key: RegistryKey, value_name: &str) -> bool {
    RuleState::new()
        .on_registry_set(&write_under(key, value_name, 0))
        .is_empty()
}

#[test]
fn a_per_user_verb_command_alerts_file_association_medium_naming_the_key_and_writer() {
    let key = format!(r"{USER_CLASSES}\{SCENARIO_VERB_COMMAND}");
    let mut state = state_with_writer();
    let alerts = state.on_registry_set(&write_under(resolved(&key), "", 0));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1546.001");
    assert_eq!(alerts[0].severity, Severity::Medium);
    for part in [
        "per-user file association command",
        "value (Default)",
        &key,
        REG_EXE,
    ] {
        assert!(
            alerts[0].message.contains(part),
            "{part} missing from {}",
            alerts[0].message
        );
    }
}

#[test]
fn every_per_user_verb_command_and_delegate_alerts_file_association_in_either_name_of_the_hive() {
    for (key, value) in [
        (format!(r"{USER_CLASSES}\txtfile\shell\open\command"), ""),
        (format!(r"{USER_CLASSES}\.txt\shell\edit\command"), ""),
        (
            format!(r"{USER_CLASSES}\{SCENARIO_VERB_COMMAND}"),
            "DelegateExecute",
        ),
        (
            r"HKU\S-1-5-21-1\Software\Classes\HTMLFILE\SHELL\OPEN\COMMAND".to_string(),
            "",
        ),
    ] {
        assert_eq!(
            single_alert(&key, value).technique,
            "T1546.001",
            r"{key}\{value} is not a file association hijack"
        );
    }
}

#[test]
fn a_verb_command_registered_for_the_machine_stays_quiet() {
    for key in [
        r"HKLM\SOFTWARE\Classes\WdMam\Shell\Open\Command",
        r"HKLM\SOFTWARE\Classes\txtfile\shell\open\command",
    ] {
        assert!(stays_quiet(resolved(key), ""), "{key} alerted");
    }
}

#[test]
fn a_verb_command_key_whose_hive_the_sensor_did_not_see_stays_quiet() {
    assert!(stays_quiet(
        unresolved(&format!(r"Software\Classes\{SCENARIO_VERB_COMMAND}")),
        ""
    ));
}

#[test]
fn the_other_values_and_keys_of_a_per_user_file_type_stay_quiet() {
    for (key, value) in [
        (
            format!(r"{USER_CLASSES}\{SCENARIO_VERB_COMMAND}"),
            "IsolatedCommand",
        ),
        (
            format!(r"{USER_CLASSES}\synthaea.scenariofile\shell\open"),
            "",
        ),
        (
            format!(r"{USER_CLASSES}\synthaea.scenariofile\DefaultIcon"),
            "",
        ),
        (format!(r"{USER_CLASSES}\.scenario"), ""),
    ] {
        assert!(stays_quiet(resolved(&key), value), r"{key}\{value} alerted");
    }
}
