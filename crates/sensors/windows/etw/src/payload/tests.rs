use proptest::prelude::*;
use schema::{EventMeta, NtlmDirection, fixtures};

use super::{
    test_fields::{Fields, Value, text_value, utf16},
    *,
};

fn meta() -> EventMeta {
    fixtures::meta()
}

mod dns {
    use super::*;

    #[test]
    fn a_completed_query_carries_its_name_type_answer_and_status() {
        let fields = Fields::of(&[
            ("QueryName", text_value("example.org")),
            ("QueryType", Value::U16(28)),
            ("QueryResults", text_value("::1;")),
            ("QueryStatus", Value::U32(0)),
        ]);

        let event = dns_query(&fields, meta()).expect("named query");

        assert_eq!(event.query, "example.org");
        assert_eq!(event.qtype, 28);
        assert_eq!(event.result.as_deref(), Some("::1;"));
        assert_eq!(event.status, 0);
    }

    #[test]
    fn a_negative_answer_has_no_result_and_keeps_its_status() {
        let fields = Fields::of(&[
            ("QueryName", text_value("nx.example.org")),
            ("QueryResults", text_value("")),
            ("QueryStatus", Value::U32(9003)),
        ]);

        let event = dns_query(&fields, meta()).expect("named query");

        assert_eq!(event.result, None);
        assert_eq!(event.status, 9003);
    }

    #[test]
    fn a_query_without_type_or_status_reads_as_type_0_and_success() {
        let fields = Fields::of(&[("QueryName", text_value("example.org"))]);

        let event = dns_query(&fields, meta()).expect("named query");

        assert_eq!((event.qtype, event.status), (0, 0));
    }

    #[test]
    fn a_record_without_a_query_name_is_dropped() {
        assert!(dns_query(&Fields::default(), meta()).is_none());
        let empty = Fields::of(&[("QueryName", text_value(""))]);
        assert!(dns_query(&empty, meta()).is_none());
    }
}

mod registry {
    use super::*;

    const RUN_KEY: &str = r"\REGISTRY\MACHINE\SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    const KEY_OBJECT: u64 = 0xffff_c08a_1234_5670;

    /// The EID 5 `SetValueKey` template of the manifest.
    fn set_value(data_type: u32, data: Vec<u8>) -> Fields {
        Fields::of(&[
            ("KeyObject", Value::Pointer(KEY_OBJECT)),
            ("KeyName", text_value("")),
            ("ValueName", text_value("updater")),
            ("Type", Value::U32(data_type)),
            ("CapturedData", Value::Bytes(data)),
        ])
    }

    fn data_of(fields: &Fields) -> Option<String> {
        value_write(fields).data
    }

    #[test]
    fn a_string_value_is_decoded_under_the_key_it_is_given() {
        let fields = set_value(REG_SZ, utf16("C:\\evil.exe\0"));
        let run = schema::RegistryKey::Resolved {
            path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".to_owned(),
        };

        let event = value_write(&fields).into_event(run.clone(), meta());

        assert_eq!(event.key, run);
        assert_eq!(event.value_name, "updater");
        assert_eq!(event.data_type, REG_SZ);
        assert_eq!(event.data.as_deref(), Some("C:\\evil.exe"));
    }

    #[test]
    fn a_write_names_its_key_object_and_no_key_name_when_the_kernel_left_it_empty() {
        let write = value_write(&set_value(REG_SZ, Vec::new()));

        assert_eq!(write.key_object, Some(KEY_OBJECT));
        assert_eq!(write.key_name, None);
    }

    #[test]
    fn a_write_keeps_the_key_name_the_kernel_wrote() {
        let mut fields = set_value(REG_SZ, Vec::new());
        fields.0.insert("KeyName", text_value(RUN_KEY));

        assert_eq!(value_write(&fields).key_name.as_deref(), Some(RUN_KEY));
    }

    #[test]
    fn a_write_with_no_captured_data_has_no_text() {
        let mut fields = set_value(REG_SZ, Vec::new());
        fields.0.remove("CapturedData");

        assert_eq!(data_of(&set_value(REG_SZ, Vec::new())), None);
        assert_eq!(data_of(&fields), None);
    }

    #[test]
    fn an_expandable_string_value_is_decoded() {
        assert_eq!(
            data_of(&set_value(REG_EXPAND_SZ, utf16("%TEMP%\\a.exe"))).as_deref(),
            Some("%TEMP%\\a.exe")
        );
    }

    #[test]
    fn a_binary_or_dword_value_has_no_text() {
        const REG_DWORD: u32 = 4;
        let write = value_write(&set_value(REG_DWORD, vec![1, 0, 0, 0]));

        assert_eq!(write.data_type, REG_DWORD);
        assert_eq!(write.data, None);
    }

    #[test]
    fn all_nul_string_data_has_no_text() {
        assert_eq!(data_of(&set_value(REG_SZ, vec![0, 0, 0, 0])), None);
    }

    #[test]
    fn a_captured_prefix_cut_inside_a_utf16_unit_keeps_its_whole_units() {
        let mut captured = utf16("C:\\long\\path");
        captured.push(b'x');
        let mut fields = set_value(REG_SZ, captured);
        fields.0.insert("DataSize", Value::U32(200));

        assert_eq!(data_of(&fields).as_deref(), Some("C:\\long\\path"));
    }

    #[test]
    fn a_complete_value_of_odd_length_keeps_its_whole_units() {
        let mut fields = set_value(REG_SZ, vec![b'a', 0, b'b']);
        fields.0.insert("DataSize", Value::U32(3));

        assert_eq!(data_of(&fields).as_deref(), Some("a"));
    }

    /// The EID 1/2 `CreateKey`/`OpenKey` template of the manifest.
    fn key_opened(status: u32, relative_name: &str) -> Fields {
        Fields::of(&[
            ("BaseObject", Value::Pointer(0)),
            ("KeyObject", Value::Pointer(KEY_OBJECT)),
            ("Status", Value::U32(status)),
            ("Disposition", Value::U32(1)),
            ("BaseName", text_value("")),
            ("RelativeName", text_value(relative_name)),
        ])
    }

    #[test]
    fn a_successful_open_names_its_key_object_and_relative_name() {
        let open = key_open(&key_opened(0, RUN_KEY)).expect("successful open");

        assert_eq!(open.key_object, KEY_OBJECT);
        assert_eq!(open.base_object, 0);
        assert_eq!(open.relative_name, RUN_KEY);
    }

    #[test]
    fn a_failed_open_or_one_without_a_status_opened_nothing() {
        const STATUS_OBJECT_NAME_NOT_FOUND: u32 = 0xc000_0034;
        let mut without_status = key_opened(0, RUN_KEY);
        without_status.0.remove("Status");

        assert_eq!(
            key_open(&key_opened(STATUS_OBJECT_NAME_NOT_FOUND, RUN_KEY)),
            None
        );
        assert_eq!(key_open(&without_status), None);
    }

    #[test]
    fn a_null_key_object_is_no_key_object() {
        let mut open_of_null = key_opened(0, RUN_KEY);
        open_of_null.0.insert("KeyObject", Value::Pointer(0));

        assert_eq!(key_object(&open_of_null), None);
        assert_eq!(key_open(&open_of_null), None);
    }
}

mod powershell {
    use super::*;

    #[test]
    fn a_fragment_carries_its_block_id_path_and_position() {
        let fields = Fields::of(&[
            ("ScriptBlockText", text_value("Invoke-Mimikatz")),
            ("ScriptBlockId", text_value("7f1c...")),
            ("Path", text_value(r"C:\t\a.ps1")),
            ("MessageNumber", Value::U32(2)),
            ("MessageTotal", Value::U32(3)),
        ]);

        let event = script_block(&fields, meta()).expect("script text");

        assert_eq!(event.text, "Invoke-Mimikatz");
        assert_eq!(event.script_block_id, "7f1c...");
        assert_eq!(event.path.as_deref(), Some(r"C:\t\a.ps1"));
        assert_eq!((event.message_number, event.message_total), (2, 3));
    }

    #[test]
    fn an_interactive_block_without_fragment_numbers_is_one_whole_script() {
        let fields = Fields::of(&[
            ("ScriptBlockText", text_value("whoami")),
            ("Path", text_value("")),
        ]);

        let event = script_block(&fields, meta()).expect("script text");

        assert_eq!(event.path, None);
        assert_eq!((event.message_number, event.message_total), (1, 1));
    }

    #[test]
    fn a_block_without_text_is_dropped() {
        assert!(script_block(&Fields::default(), meta()).is_none());
    }
}

mod wmi {
    use super::*;

    #[test]
    fn only_exec_query_and_exec_method_are_read() {
        assert_eq!(WmiOperation::from_id(23), Some(WmiOperation::ExecQuery));
        assert_eq!(WmiOperation::from_id(24), Some(WmiOperation::ExecMethod));
        assert_eq!(WmiOperation::from_id(11), None);
        assert_eq!(WmiOperation::from_id(22), None);
        assert_eq!(WmiOperation::from_id(25), None);
    }

    #[test]
    fn the_event_id_filter_is_exactly_the_ids_read() {
        for event_id in 0..=u16::MAX {
            assert_eq!(
                WmiRecord::EVENT_IDS.contains(&event_id),
                WmiRecord::from_id(event_id).is_some(),
                "EID {event_id}"
            );
        }
    }

    #[test]
    fn a_consumer_binding_is_read_from_5861() {
        assert_eq!(WmiRecord::from_id(5861), Some(WmiRecord::ConsumerBinding));
        assert_eq!(
            WmiRecord::from_id(23),
            Some(WmiRecord::Activity(WmiOperation::ExecQuery))
        );
        assert_eq!(WmiRecord::from_id(5860), None);
    }

    /// A 5861 as the Windows 11 lab logged it (2026-12-11), the `CreatorSID` arrays dropped.
    fn logged_binding() -> Fields {
        Fields::of(&[
            ("Namespace", text_value("//./root/subscription")),
            ("ESS", text_value("SynthaeaScenario")),
            (
                "CONSUMER",
                text_value("CommandLineEventConsumer=\"SynthaeaScenario\""),
            ),
            (
                "PossibleCause",
                text_value(
                    "Binding EventFilter: \ninstance of __EventFilter\n{\n\
                     \tQuery = \"SELECT * FROM __InstanceModificationEvent WITHIN 3600\";\n};\n\
                     Perm. Consumer: \ninstance of CommandLineEventConsumer\n{\n\
                     \tCommandLineTemplate = \"C:\\\\absent\\\\payload.exe\";\n\
                     \tName = \"SynthaeaScenario\";\n};\n",
                ),
            ),
        ])
    }

    #[test]
    fn a_binding_carries_its_filter_consumer_and_what_the_consumer_runs() {
        let Some(Event::WmiBinding(event)) =
            WmiRecord::ConsumerBinding.decode(&logged_binding(), meta())
        else {
            panic!("a binding");
        };
        assert_eq!(event.namespace, "//./root/subscription");
        assert_eq!(event.filter_name, "SynthaeaScenario");
        assert_eq!(event.consumer_class, "CommandLineEventConsumer");
        assert_eq!(event.consumer_name, "SynthaeaScenario");
        assert_eq!(
            event.filter_query.as_deref(),
            Some("SELECT * FROM __InstanceModificationEvent WITHIN 3600")
        );
        assert_eq!(
            event.consumer_action.as_deref(),
            Some(r"C:\absent\payload.exe")
        );
    }

    #[test]
    fn a_script_consumer_runs_its_script_file_or_text() {
        let script_text = Fields::of(&[
            ("CONSUMER", text_value("ActiveScriptEventConsumer=\"s\"")),
            (
                "PossibleCause",
                text_value("Perm. Consumer: \n\tScriptText = \"CreateObject(1)\";\n"),
            ),
        ]);
        let event = wmi_binding(&script_text, meta()).expect("binding");
        assert_eq!(event.consumer_action.as_deref(), Some("CreateObject(1)"));
        assert_eq!(event.filter_query, None);
    }

    #[test]
    fn a_binding_without_a_consumer_path_is_not_forwarded() {
        assert!(wmi_binding(&Fields::default(), meta()).is_none());
        let unreadable = Fields::of(&[("CONSUMER", text_value("no path"))]);
        assert!(wmi_binding(&unreadable, meta()).is_none());
    }

    #[test]
    fn a_query_carries_its_namespace_and_wql() {
        let fields = Fields::of(&[
            ("NamespaceName", text_value(r"root\cimv2")),
            ("Query", text_value("SELECT * FROM AntiVirusProduct")),
        ]);

        let event = wmi_activity(WmiOperation::ExecQuery, &fields, meta()).expect("query");

        assert_eq!(event.namespace, r"root\cimv2");
        assert_eq!(
            event.query.as_deref(),
            Some("SELECT * FROM AntiVirusProduct")
        );
        assert_eq!(event.method, None);
    }

    #[test]
    fn a_method_call_reads_class_dot_method() {
        let fields = Fields::of(&[
            ("ObjectPath", text_value("Win32_Process")),
            ("MethodName", text_value("Create")),
        ]);

        let event = wmi_activity(WmiOperation::ExecMethod, &fields, meta()).expect("method");

        assert_eq!(event.method.as_deref(), Some("Win32_Process.Create"));
        assert_eq!(event.query, None);
    }

    #[test]
    fn a_method_call_naming_only_its_class_or_only_its_method_is_kept() {
        let class_only = Fields::of(&[("ObjectPath", text_value("Win32_Process"))]);
        let method_only = Fields::of(&[("MethodName", text_value("Create"))]);

        let class = wmi_activity(WmiOperation::ExecMethod, &class_only, meta());
        let method = wmi_activity(WmiOperation::ExecMethod, &method_only, meta());

        assert_eq!(
            class.and_then(|event| event.method).as_deref(),
            Some("Win32_Process.")
        );
        assert_eq!(
            method.and_then(|event| event.method).as_deref(),
            Some(".Create")
        );
    }

    #[test]
    fn an_operation_naming_neither_query_nor_method_is_dropped() {
        assert!(wmi_activity(WmiOperation::ExecQuery, &Fields::default(), meta()).is_none());
        assert!(wmi_activity(WmiOperation::ExecMethod, &Fields::default(), meta()).is_none());
    }
}

mod dotnet {
    use super::*;

    #[test]
    fn an_in_memory_assembly_is_forwarded_with_its_name_and_flags() {
        let fields = Fields::of(&[
            ("AssemblyFlags", Value::U32(ASSEMBLY_FLAG_DYNAMIC | 0x1)),
            (
                "FullyQualifiedAssemblyName",
                text_value("Seatbelt, Version=1.0.0.0, Culture=neutral, PublicKeyToken=null"),
            ),
        ]);

        let event = assembly_load(&fields, meta()).expect("dynamic assembly");

        assert!(event.assembly_name.starts_with("Seatbelt,"));
        assert_eq!(event.flags, ASSEMBLY_FLAG_DYNAMIC | 0x1);
    }

    #[test]
    fn a_file_backed_assembly_is_dropped() {
        let fields = Fields::of(&[
            ("AssemblyFlags", Value::U32(0x1)),
            ("FullyQualifiedAssemblyName", text_value("System.Core")),
        ]);

        assert!(assembly_load(&fields, meta()).is_none());
    }

    #[test]
    fn an_in_memory_assembly_without_a_name_is_dropped() {
        let fields = Fields::of(&[("AssemblyFlags", Value::U32(ASSEMBLY_FLAG_DYNAMIC))]);

        assert!(assembly_load(&fields, meta()).is_none());
    }
}

mod smb {
    use super::*;

    #[test]
    fn a_connection_carries_its_server_name() {
        let fields = Fields::of(&[("ServerName", text_value("FILESRV01"))]);

        let event = smb_connect(&fields, meta()).expect("named server");

        assert_eq!(event.server_name, "FILESRV01");
    }

    #[test]
    fn a_connection_without_a_server_name_is_dropped() {
        assert!(smb_connect(&Fields::default(), meta()).is_none());
    }
}

mod ldap {
    use super::*;

    #[test]
    fn the_pid_is_the_process_id_field_else_the_header() {
        let with_field = Fields::of(&[("ProcessId", Value::U32(812))]);

        assert_eq!(ldap_pid(&with_field, 4), 812);
        assert_eq!(ldap_pid(&Fields::default(), 4), 4);
    }

    #[test]
    fn a_search_carries_its_filter_base_scope_and_attributes() {
        let fields = Fields::of(&[
            ("SearchFilter", text_value("(objectClass=user)")),
            ("DistinguishedName", text_value("DC=corp,DC=local")),
            ("ScopeOfSearch", Value::U32(2)),
            ("AttributeList", text_value("sAMAccountName;memberOf")),
        ]);

        let event = ldap_search(&fields, meta());

        assert_eq!(event.filter, "(objectClass=user)");
        assert_eq!(event.base_dn, "DC=corp,DC=local");
        assert_eq!(event.scope, 2);
        assert_eq!(event.attributes, ["sAMAccountName", "memberOf"]);
    }

    #[test]
    fn a_search_with_no_fields_is_a_base_scope_search_with_nothing_named() {
        let event = ldap_search(&Fields::default(), meta());

        assert_eq!(event.filter, "");
        assert_eq!(event.scope, 0);
        assert!(event.attributes.is_empty());
    }
}

mod ntlm {
    use super::*;

    #[test]
    fn the_event_id_filter_is_exactly_the_ids_read() {
        for event_id in 0..=u16::MAX {
            assert_eq!(
                NTLM_EVENT_IDS.contains(&event_id),
                ntlm_direction(event_id).is_some(),
                "EID {event_id}"
            );
        }
    }

    #[test]
    fn the_direction_follows_the_event_id() {
        for id in [4020, 4021, 4026, 4027] {
            assert_eq!(ntlm_direction(id), Some(NtlmDirection::Outgoing));
        }
        for id in [4022, 4023] {
            assert_eq!(ntlm_direction(id), Some(NtlmDirection::Incoming));
        }
        assert_eq!(ntlm_direction(4001), None);
    }

    #[test]
    fn the_pid_is_read_as_an_integer_then_as_hex_text_then_from_the_header() {
        let integer = Fields::of(&[("ProcessPID", Value::U32(4))]);
        let hex_text = Fields::of(&[("ProcessPID", text_value("0x2a8"))]);

        assert_eq!(ntlm_pid(&integer, 700), 4);
        assert_eq!(ntlm_pid(&hex_text, 700), 0x2a8);
        assert_eq!(ntlm_pid(&Fields::default(), 700), 700);
    }

    #[test]
    fn an_outgoing_authentication_targets_the_service_at_the_target_ip() {
        let fields = Fields::of(&[
            ("Username", text_value("alice")),
            ("DomainName", text_value("CORP")),
            ("TargetService", text_value("cifs/10.0.0.5")),
            ("TargetMachine", text_value("FILESRV01")),
            ("TargetIP", text_value("10.0.0.5")),
            ("ClientIP", text_value("10.0.0.9")),
            ("NtlmVersion", text_value("NTLMv2")),
            ("Status", Value::U32(0xc000_006d)),
        ]);

        let event = ntlm_auth(NtlmDirection::Outgoing, &fields);

        assert_eq!(event.user, r"CORP\alice");
        assert_eq!(event.target, "cifs/10.0.0.5");
        assert_eq!(event.remote_address, "10.0.0.5".parse().ok());
        assert_eq!(event.ntlm_version, "NTLMv2");
        assert_eq!(event.status, None, "only an incoming record has a status");
    }

    #[test]
    fn a_target_service_spelled_as_absent_falls_back_to_the_machine() {
        for absent in ["", "-", "Null", "(NULL)"] {
            let fields = Fields::of(&[
                ("TargetService", text_value(absent)),
                ("TargetMachine", text_value("FILESRV01")),
            ]);

            let event = ntlm_auth(NtlmDirection::Outgoing, &fields);

            assert_eq!(event.target, "FILESRV01", "service {absent:?}");
        }
    }

    #[test]
    fn an_incoming_authentication_is_from_the_client_ip_with_its_status_in_hex() {
        let fields = Fields::of(&[
            ("ClientIP", text_value(" 10.0.0.9 ")),
            ("TargetIP", text_value("10.0.0.5")),
            ("Status", Value::U32(0xc000_006d)),
        ]);

        let event = ntlm_auth(NtlmDirection::Incoming, &fields);

        assert_eq!(event.remote_address, "10.0.0.9".parse().ok());
        assert_eq!(event.status.as_deref(), Some("0xc000006d"));
    }

    #[test]
    fn an_integer_status_is_padded_to_eight_hex_digits() {
        let fields = Fields::of(&[("Status", Value::U32(4))]);

        let status = ntlm_auth(NtlmDirection::Incoming, &fields).status;

        assert_eq!(status.as_deref(), Some("0x00000004"));
    }

    #[test]
    fn the_event_carries_the_authentication_and_the_process_meta() {
        let fields = Fields::of(&[
            ("Username", text_value("alice")),
            ("TargetService", text_value("cifs/srv")),
            ("ClientIP", text_value("10.0.0.9")),
            ("NtlmVersion", text_value("NTLMv2")),
            ("Status", Value::U32(0xc000_006d)),
        ]);
        let auth = ntlm_auth(NtlmDirection::Incoming, &fields);

        let event = auth.clone().into_event(meta());

        assert_eq!(event.meta, meta());
        assert_eq!(
            (
                event.direction,
                event.user,
                event.target,
                event.remote_address,
                event.ntlm_version,
                event.status
            ),
            (
                auth.direction,
                auth.user,
                auth.target,
                auth.remote_address,
                auth.ntlm_version,
                auth.status
            )
        );
        assert!(
            event.remote_address.is_some(),
            "the fixture carries an address"
        );
    }

    #[test]
    fn a_failure_and_the_success_after_it_are_two_dedup_keys() {
        let failure = Fields::of(&[
            ("Username", text_value("alice")),
            ("Status", Value::U32(0xc000_006d)),
        ]);
        let success = Fields::of(&[("Username", text_value("alice")), ("Status", Value::U32(0))]);
        let failure = ntlm_auth(NtlmDirection::Incoming, &failure);
        let success = ntlm_auth(NtlmDirection::Incoming, &success);

        assert_ne!(failure.dedup_key(4023), success.dedup_key(4022));
        assert_ne!(failure.dedup_key(4023), failure.dedup_key(4022));
        assert_eq!(failure.dedup_key(4023), failure.clone().dedup_key(4023));
    }

    #[test]
    fn records_that_differ_only_in_status_are_two_dedup_keys() {
        let failure = Fields::of(&[
            ("Username", text_value("alice")),
            ("Status", Value::U32(0xc000_006d)),
        ]);
        let success = Fields::of(&[("Username", text_value("alice")), ("Status", Value::U32(0))]);
        let failure = ntlm_auth(NtlmDirection::Incoming, &failure);
        let success = ntlm_auth(NtlmDirection::Incoming, &success);

        assert_ne!(failure.dedup_key(4022), success.dedup_key(4022));
    }

    #[test]
    fn an_incoming_status_given_as_text_is_kept_only_when_hex() {
        let hex = Fields::of(&[("Status", text_value("0xc000006d"))]);
        let word = Fields::of(&[("Status", text_value("Success"))]);

        let hex_status = ntlm_auth(NtlmDirection::Incoming, &hex).status;
        let word_status = ntlm_auth(NtlmDirection::Incoming, &word).status;

        assert_eq!(hex_status.as_deref(), Some("0xc000006d"));
        assert_eq!(word_status, None);
    }

    #[test]
    fn an_unparsable_address_is_absent() {
        let fields = Fields::of(&[("TargetIP", text_value("-"))]);

        assert_eq!(
            ntlm_auth(NtlmDirection::Outgoing, &fields).remote_address,
            None
        );
    }

    #[test]
    fn the_process_name_is_the_process_name_field() {
        let fields = Fields::of(&[("ProcessName", text_value("System"))]);

        assert_eq!(ntlm_process_name(&fields), "System");
        assert_eq!(ntlm_process_name(&Fields::default()), "");
    }
}

/// Every payload field is written by the provider for whatever process it observes: any
/// value of any type, under any name, must decode or drop, never panic on the callback thread.
mod never_panics {
    use super::*;

    const NAMES: [&str; 44] = [
        "Namespace",
        "ESS",
        "CONSUMER",
        "PossibleCause",
        "DataSize",
        "Username",
        "DomainName",
        "TargetService",
        "TargetMachine",
        "TargetIP",
        "ClientIP",
        "NtlmVersion",
        "ProcessName",
        "ScopeOfSearch",
        "ProcessId",
        "SearchFilter",
        "DistinguishedName",
        "MessageTotal",
        "QueryName",
        "QueryType",
        "QueryResults",
        "QueryStatus",
        "KeyName",
        "ValueName",
        "Type",
        "CapturedData",
        "ScriptBlockText",
        "ScriptBlockId",
        "Path",
        "MessageNumber",
        "NamespaceName",
        "Query",
        "ObjectPath",
        "MethodName",
        "AssemblyFlags",
        "FullyQualifiedAssemblyName",
        "ServerName",
        "AttributeList",
        "ProcessPID",
        "Status",
        "KeyObject",
        "BaseObject",
        "BaseName",
        "RelativeName",
    ];

    fn any_value() -> impl Strategy<Value = Value> {
        prop_oneof![
            any::<String>().prop_map(Value::Text),
            any::<u16>().prop_map(Value::U16),
            any::<u32>().prop_map(Value::U32),
            prop::collection::vec(any::<u8>(), 0..64).prop_map(Value::Bytes),
            any::<u64>().prop_map(Value::Pointer),
        ]
    }

    fn any_fields() -> impl Strategy<Value = Fields> {
        prop::collection::vec((prop::sample::select(NAMES.to_vec()), any_value()), 0..12)
            .prop_map(|fields| Fields(fields.into_iter().collect()))
    }

    proptest! {
        #[test]
        fn decoding_arbitrary_fields_never_panics(fields in any_fields(), data in prop::collection::vec(any::<u8>(), 0..64)) {
            let _ = dns_query(&fields, meta());
            let _ = value_write(&fields);
            let _ = key_open(&fields);
            let _ = decode_reg_string(&data);
            let _ = script_block(&fields, meta());
            let _ = wmi_activity(WmiOperation::ExecQuery, &fields, meta());
            let _ = wmi_activity(WmiOperation::ExecMethod, &fields, meta());
            let _ = wmi_binding(&fields, meta());
            let text = String::from_utf8_lossy(&data);
            let instances = mof::BindingInstances::split(&text);
            let _ = mof::string_property(instances.filter, "Query");
            let _ = mof::string_property(instances.consumer, "CommandLineTemplate");
            let _ = mof::object_path(&text);
            let _ = assembly_load(&fields, meta());
            let _ = smb_connect(&fields, meta());
            let _ = ldap_pid(&fields, 0);
            let _ = ldap_search(&fields, meta());
            let _ = ntlm_pid(&fields, 0);
            let _ = ntlm_auth(NtlmDirection::Outgoing, &fields);
            let _ = ntlm_auth(NtlmDirection::Incoming, &fields).dedup_key(4022);
        }
    }
}
