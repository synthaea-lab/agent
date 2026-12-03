//! Normalizes `AuditEvent` into `schema::Event`.
//! Platform-independent, unit-testable on any OS.

use schema::{
    ConnectEvent, Event, EventMeta, ExecEvent, POLICY_MECHANISM_SELINUX, PolicyDenialEvent, User,
};

use crate::classify::AuditEvent;

/// Converts `AuditEvent::Exec` to `schema::Event::Exec`.
///
/// # Panics
///
/// Panics if called on a non-Exec event (internal misuse).
#[must_use]
pub fn exec_event(evt: &AuditEvent, timestamp_ns: u64) -> Event {
    let AuditEvent::Exec {
        pid,
        uid,
        gid,
        image_path,
        argv,
        argv_incomplete,
    } = evt
    else {
        panic!("normalize::exec_event called on non-Exec event");
    };

    let mut argv = argv.clone();
    let cmdline_truncated = schema::bound_argv(&mut argv) || *argv_incomplete;

    Event::Exec(ExecEvent {
        meta: EventMeta {
            timestamp_ns,
            pid: *pid,
            ppid: 0, // HONEST: audit doesn't provide this
            user: User::Unix {
                uid: *uid,
                gid: *gid,
            },
            comm: comm_from_path(image_path),
            container: None, // Phase 1: no container attribution
            process_generation: None,
            parent_process_generation: None,
        },
        image_path: image_path.clone(),
        cmdline: argv.join(" "),
        argv,
        cmdline_truncated,
        // Whole unless the budget cut it or a piece never arrived (#51), either way by an
        // unmeasured amount.
        argv_omitted_bytes: (!cmdline_truncated).then_some(0),
        parent_comm: None, // HONEST: audit doesn't track parent
        parent_image_path: None,
        parent_cmdline: None,
        spoofed_parent_pid: None, // T1134.004 is Windows-only; the creator is not observable here
        sha256: None,             // Filled by enrichment
        signature: None,
        original_file_name: None, // Filled by enrichment (#983); Linux has no PE resource anyway
        company_name: None,
        file_description: None,
        product_name: None,
        image_file_id: None,
        image_realpath: None,
        env_security: Vec::new(), // Phase 1: no environment capture on this sensor
    })
}

/// Converts `AuditEvent::Connect` to `schema::Event::Connect`.
///
/// # Panics
///
/// Panics if called on a non-Connect event (internal misuse).
#[must_use]
pub fn connect_event(evt: &AuditEvent, timestamp_ns: u64) -> Event {
    let AuditEvent::Connect {
        pid,
        uid,
        gid,
        remote_addr,
        protocol: _,
    } = evt
    else {
        panic!("normalize::connect_event called on non-Connect event");
    };

    Event::Connect(ConnectEvent {
        meta: EventMeta {
            timestamp_ns,
            pid: *pid,
            ppid: 0,
            user: User::Unix {
                uid: *uid,
                gid: *gid,
            },
            comm: String::from("unknown"), // audit doesn't provide comm
            container: None,
            process_generation: None,
            parent_process_generation: None,
        },
        daddr: remote_addr.ip(),
        dport: remote_addr.port(),
    })
}

/// Extract comm from `image_path` (`"/usr/bin/ls"` -> `"ls"`)
fn comm_from_path(path: &str) -> String {
    path.rsplit('/').next().unwrap_or(path).to_string()
}

/// Converts `AuditEvent::PolicyDenial` to `schema::Event::PolicyDenial` (#297).
///
/// # Panics
///
/// Panics if called on a non-`PolicyDenial` event (internal misuse).
#[must_use]
pub fn policy_denial_event(evt: &AuditEvent, timestamp_ns: u64) -> Event {
    let AuditEvent::PolicyDenial {
        comm,
        scontext,
        tcontext,
        tclass,
        action,
        permissive,
        object_path,
    } = evt
    else {
        panic!("normalize::policy_denial_event called on non-PolicyDenial event");
    };

    Event::PolicyDenial(PolicyDenialEvent {
        meta: EventMeta {
            timestamp_ns,
            pid: 0, // HONEST: the AVC preamble corrupts pid, see AuditEvent::PolicyDenial's doc
            ppid: 0, // HONEST: audit doesn't provide this
            user: User::Unknown, // HONEST: classify_avc doesn't extract uid/gid
            comm: comm.clone().unwrap_or_else(|| "unknown".into()),
            container: None,
            process_generation: None,
            parent_process_generation: None,
        },
        mechanism: POLICY_MECHANISM_SELINUX.into(),
        subject_context: scontext.clone(),
        object_context: tcontext.clone(),
        object_class: tclass.clone(),
        action: action.clone(),
        enforced: !permissive,
        object_path: object_path.clone(),
    })
}

/// The `SIGKILL` of the previous agent instance, as an `Event::Signal`: `meta` is the sender, the
/// target `target_pid`, the old instance's pid (the record may name its group or every process). The same shape the eBPF sensor replays from its pinned map, so the same
/// rule attributes it (#275). `target_image_path` is this agent's own executable.
#[must_use]
pub fn sigkill_event(
    record: &crate::killrec::SigkillRecord,
    target_pid: u32,
    target_image_path: Option<String>,
) -> Event {
    Event::Signal(schema::SignalEvent {
        meta: EventMeta {
            timestamp_ns: record.timestamp_ns,
            pid: record.sender_pid,
            ppid: record.sender_ppid,
            user: User::Unix {
                uid: record.uid,
                gid: record.gid,
            },
            comm: record.comm.clone(),
            container: None,
            process_generation: None,
            parent_process_generation: None,
        },
        signal: 9,
        target_pid,
        target_image_path,
        target_unit: None,
        sender_unreliable: false,
        // The audit fallback does not identify the watchdog (#322), so this kill stays High.
        sender_is_watchdog: false,
        signals_lost: 0,
    })
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, SocketAddr};

    use super::*;

    #[test]
    fn normalize_exec() {
        let audit_evt = AuditEvent::Exec {
            pid: 1234,
            uid: 1000,
            gid: 1000,
            image_path: "/bin/ls".to_string(),
            argv: vec!["/bin/ls".to_string(), "-la".to_string()],
            argv_incomplete: false,
        };

        let schema_evt = exec_event(&audit_evt, 1_234_567_890_000_000_000);
        match schema_evt {
            Event::Exec(e) => {
                assert_eq!(e.meta.pid, 1234);
                assert_eq!(e.meta.ppid, 0); // Honest: no ppid from audit
                assert_eq!(e.meta.comm, "ls");
                assert_eq!(e.image_path, "/bin/ls");
                assert_eq!(e.cmdline, "/bin/ls -la");
                assert_eq!(e.argv, vec!["/bin/ls", "-la"]);
                assert!(!e.cmdline_truncated);
                assert_eq!(e.parent_comm, None);
                assert_eq!(e.parent_image_path, None);
            }
            _ => panic!("expected Event::Exec"),
        }
    }

    #[test]
    fn exec_event_cuts_a_padded_argv_and_flags_it() {
        // #1112, auditd side: EXECVE records carry the whole argv too.
        let audit_evt = AuditEvent::Exec {
            pid: 1234,
            uid: 1000,
            gid: 1000,
            image_path: "/bin/sh".to_string(),
            argv: vec!["/bin/sh".into(), "-c".into(), "Q".repeat(2 * 1024 * 1024)],
            argv_incomplete: false,
        };
        let Event::Exec(e) = exec_event(&audit_evt, 0) else {
            panic!("expected Event::Exec");
        };
        assert!(e.cmdline_truncated);
        assert_eq!(e.argv[..2], ["/bin/sh", "-c"], "the head is kept");
        assert!(e.cmdline.len() < schema::ARGV_CAPTURE_BUDGET);
    }

    #[test]
    fn an_exec_missing_argv_pieces_is_flagged_truncated() {
        // #51: the head of a split argv still makes an event, marked as cut.
        let audit_evt = AuditEvent::Exec {
            pid: 1234,
            uid: 1000,
            gid: 1000,
            image_path: "sh".to_string(),
            argv: vec!["sh".into(), "-c".into(), "true".into()],
            argv_incomplete: true,
        };
        let Event::Exec(e) = exec_event(&audit_evt, 0) else {
            panic!("expected Event::Exec");
        };
        assert!(e.cmdline_truncated);
        assert_eq!(e.argv_omitted_bytes, None, "the missing part is unmeasured");
        assert_eq!(e.cmdline, "sh -c true");
    }

    #[test]
    fn normalize_connect() {
        let audit_evt = AuditEvent::Connect {
            pid: 5678,
            uid: 1001,
            gid: 1001,
            remote_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), 443),
            protocol: 6,
        };

        let schema_evt = connect_event(&audit_evt, 9_876_543_210_000_000_000);
        match schema_evt {
            Event::Connect(e) => {
                assert_eq!(e.meta.pid, 5678);
                assert_eq!(e.meta.ppid, 0); // Honest: no ppid from audit
                assert_eq!(e.daddr, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
                assert_eq!(e.dport, 443);
            }
            _ => panic!("expected Event::Connect"),
        }
    }

    #[test]
    fn normalize_policy_denial() {
        let audit_evt = AuditEvent::PolicyDenial {
            comm: Some("httpd".to_string()),
            scontext: Some("system_u:system_r:httpd_t:s0".to_string()),
            tcontext: Some("system_u:object_r:user_home_t:s0".to_string()),
            tclass: Some("file".to_string()),
            action: Some("read".to_string()),
            permissive: false,
            object_path: Some("/home/alice/.ssh/id_rsa".to_string()),
        };

        let schema_evt = policy_denial_event(&audit_evt, 1_756_900_100_000_000_000);
        match schema_evt {
            Event::PolicyDenial(e) => {
                assert_eq!(e.meta.pid, 0); // Honest: AVC preamble corrupts pid
                assert_eq!(e.meta.comm, "httpd");
                assert_eq!(e.mechanism, schema::POLICY_MECHANISM_SELINUX);
                assert_eq!(
                    e.subject_context.as_deref(),
                    Some("system_u:system_r:httpd_t:s0")
                );
                assert_eq!(
                    e.object_context.as_deref(),
                    Some("system_u:object_r:user_home_t:s0")
                );
                assert_eq!(e.object_class.as_deref(), Some("file"));
                assert_eq!(e.action.as_deref(), Some("read"));
                assert!(e.enforced);
                assert_eq!(e.object_path.as_deref(), Some("/home/alice/.ssh/id_rsa"));
            }
            _ => panic!("expected Event::PolicyDenial"),
        }
    }

    #[test]
    fn normalize_policy_denial_permissive_mode_is_not_enforced() {
        let audit_evt = AuditEvent::PolicyDenial {
            comm: None,
            scontext: Some("unconfined_u:unconfined_r:unconfined_t:s0".to_string()),
            tcontext: None,
            tclass: Some("process".to_string()),
            action: None,
            permissive: true,
            object_path: None,
        };

        let Event::PolicyDenial(e) = policy_denial_event(&audit_evt, 0) else {
            panic!("expected Event::PolicyDenial");
        };
        assert!(!e.enforced);
        assert_eq!(e.meta.comm, "unknown"); // Honest: no comm on this record
        assert_eq!(e.object_path, None);
    }

    #[test]
    fn comm_extraction() {
        assert_eq!(comm_from_path("/usr/bin/python3"), "python3");
        assert_eq!(comm_from_path("./local"), "local");
        assert_eq!(comm_from_path("bare"), "bare");
    }
}
