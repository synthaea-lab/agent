//! Extended correlation features (T2 v2) for supervised additive tree ensembles.
//!
//! All 31 features are computed exclusively from events that `correlator::is_correlated`
//! already retains on [`EventBus`] (`Exec`, `Connect`, `FileOpen`, `NetworkFlow`,
//! `DnsQuery`, `UdpSend`, `SmbConnect`, `AssemblyLoad`), guaranteeing exact parity between
//! live scoring and `agent ml-features snapshots-v2`.
//!
//! Capture shortcuts (`uid == 0`, `parent_cmdline` length) are intentionally excluded so the
//! model relies on behavioral, path, network, and non-leaky lineage signals rather than
//! lab-runner artifacts.

use std::{collections::HashSet, net::IpAddr};

use event_window::EventBus;
use schema::Event;

use crate::features::lineage::{SHELL_COMMS, WEBSERVER_COMMS};

/// Number of features in the T2 v2 correlation vector.
pub const FEATURE_COUNT: usize = 31;

/// Index of `event_count` in [`FEATURE_NAMES`] — matches v1's gate index.
pub const EVENT_COUNT_IDX: usize = 7;

/// Feature names in output order — must match the ONNX model's input column order.
pub const FEATURE_NAMES: [&str; FEATURE_COUNT] = [
    // Core 8 (same indices as v1)
    "spawn_count",
    "connect_count",
    "filewrite_count",
    "unique_daddr_count",
    "unique_dport_count",
    "has_full_chain",
    "span_s",
    "event_count",
    // Behavioral event mix
    "fileread_count",
    "dns_query_count",
    "udp_send_count",
    "distinct_event_types",
    // Path semantics
    "paths_in_tmp_count",
    "paths_in_etc_count",
    "sensitive_path_count",
    "hidden_file_count",
    "distinct_dirs_count",
    // Network & timing
    "external_dest_count",
    "time_to_first_connect_s",
    "event_rate_per_s",
    // Non-leaky process & lineage context (no uid==0, no parent_cmdline)
    "has_exec",
    "img_in_tmp",
    "img_in_home",
    "img_in_sys",
    "comm_is_shell",
    "comm_is_interpreter",
    "parent_is_shell",
    "parent_is_webserver",
    "parent_is_interpreter",
    "cmdline_len_log1p",
    "argc",
];

const TMP_PREFIXES: &[&str] = &["/tmp/", "/dev/shm/", "/var/tmp/"];
const TMP_WIN_SUBSTRS: &[&str] = &["\\temp\\", "\\tmp\\", "\\appdata\\"];
const SYS_PREFIXES: &[&str] = &["/usr/", "/bin/", "/sbin/", "/lib", "/opt/"];
const HOME_PREFIXES: &[&str] = &["/home/", "/root/"];
const SENSITIVE_SUBSTRS: &[&str] = &[
    "/etc/shadow",
    "/etc/passwd",
    "/etc/sudoers",
    "/.ssh/",
    "/etc/cron",
    "/var/spool/cron",
    "/etc/systemd",
    "/usr/lib/systemd",
    "/etc/ld.so",
    "/etc/profile",
    ".bashrc",
    ".profile",
    "/etc/init",
    "/etc/rc",
];
const INTERPRETER_PREFIXES: &[&str] = &["python", "perl", "ruby", "node", "php", "lua"];

/// Event variants retained on the correlator's [`EventBus`] that feed the T2 v2 vector.
#[must_use]
pub(crate) fn is_modeled(event: &Event) -> bool {
    matches!(
        event,
        Event::Exec(_)
            | Event::Connect(_)
            | Event::FileOpen(_)
            | Event::NetworkFlow(_)
            | Event::DnsQuery(_)
            | Event::UdpSend(_)
            | Event::SmbConnect(_)
            | Event::AssemblyLoad(_)
    )
}

fn event_type_bit(event: &Event) -> u8 {
    match event {
        Event::Exec(_) => 1 << 0,
        Event::Connect(_) => 1 << 1,
        Event::FileOpen(_) => 1 << 2,
        Event::NetworkFlow(_) => 1 << 3,
        Event::DnsQuery(_) => 1 << 4,
        Event::UdpSend(_) => 1 << 5,
        Event::SmbConnect(_) => 1 << 6,
        Event::AssemblyLoad(_) => 1 << 7,
        _ => 0,
    }
}

fn is_tmp_path(path: &str) -> bool {
    if TMP_PREFIXES.iter().any(|p| path.starts_with(p)) {
        return true;
    }
    let lower = path.to_ascii_lowercase();
    TMP_WIN_SUBSTRS.iter().any(|s| lower.contains(s))
}

fn is_sensitive_path(path: &str) -> bool {
    SENSITIVE_SUBSTRS.iter().any(|s| path.contains(s))
}

fn is_hidden_file(path: &str) -> bool {
    let base = path.rsplit(['/', '\\']).next().unwrap_or(path);
    base.starts_with('.') && base != "." && base != ".."
}

fn parent_dir(path: &str) -> &str {
    path.rsplit_once(['/', '\\']).map_or("", |(dir, _)| dir)
}

fn basename_lower(name: &str) -> String {
    name.rsplit(['/', '\\'])
        .next()
        .unwrap_or(name)
        .to_ascii_lowercase()
}

fn matches_comm_list(comm: &str, list: &[&str]) -> bool {
    let base = basename_lower(comm);
    list.iter().any(|&item| base == item.to_ascii_lowercase())
}

fn is_interpreter(comm: &str) -> bool {
    let base = basename_lower(comm);
    INTERPRETER_PREFIXES.iter().any(|p| base.starts_with(p))
}

fn is_external_ip(addr: IpAddr) -> bool {
    match addr.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            !(a == 0
                || a == 10
                || a == 127
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && b == 168)
                || (224..=255).contains(&a))
        }
        IpAddr::V6(v6) => {
            let seg0 = v6.segments()[0];
            !(v6.is_loopback()
                || v6.is_unspecified()
                || (seg0 & 0xffc0) == 0xfe80
                || (seg0 & 0xfe00) == 0xfc00
                || (seg0 & 0xff00) == 0xff00)
        }
    }
}

/// Extracts the 31-feature T2 v2 correlation vector for `(pid, generation)` over the
/// bus's current window, in [`FEATURE_NAMES`] order.
#[must_use]
pub fn extract_features(bus: &EventBus, pid: u32, generation: Option<u64>) -> [f32; FEATURE_COUNT] {
    let events: Vec<&Event> = bus
        .events_for_pid(pid, generation)
        .filter(|e| is_modeled(e))
        .collect();

    if events.is_empty() {
        let mut empty = [0.0_f32; FEATURE_COUNT];
        empty[18] = -1.0; // time_to_first_connect_s absent
        return empty;
    }

    let mut spawn_count: usize = 0;
    let mut connect_count: usize = 0;
    let mut filewrite_count: usize = 0;
    let mut fileread_count: usize = 0;
    let mut dns_query_count: usize = 0;
    let mut udp_send_count: usize = 0;
    let mut type_mask: u8 = 0;

    let mut daddrs: HashSet<IpAddr> = HashSet::new();
    let mut dports: HashSet<u16> = HashSet::new();
    let mut ext_addrs: HashSet<IpAddr> = HashSet::new();

    let mut paths_in_tmp: usize = 0;
    let mut paths_in_etc: usize = 0;
    let mut sensitive_paths: usize = 0;
    let mut hidden_files: usize = 0;
    let mut dirs: HashSet<&str> = HashSet::new();

    let mut min_ts: u64 = u64::MAX;
    let mut max_ts: u64 = 0;
    let mut first_connect_ts: Option<u64> = None;
    let mut first_exec: Option<&schema::ExecEvent> = None;

    for e in &events {
        let ts = e.meta().timestamp_ns;
        min_ts = min_ts.min(ts);
        max_ts = max_ts.max(ts);
        type_mask |= event_type_bit(e);

        match e {
            Event::Exec(ex) => {
                spawn_count += 1;
                if first_exec.is_none() {
                    first_exec = Some(ex);
                }
            }
            Event::Connect(c) => {
                connect_count += 1;
                daddrs.insert(c.daddr);
                dports.insert(c.dport);
                if is_external_ip(c.daddr) {
                    ext_addrs.insert(c.daddr);
                }
                first_connect_ts = Some(first_connect_ts.map_or(ts, |prev| prev.min(ts)));
            }
            Event::NetworkFlow(f) => {
                daddrs.insert(f.daddr);
                dports.insert(f.dport);
                if is_external_ip(f.daddr) {
                    ext_addrs.insert(f.daddr);
                }
            }
            Event::UdpSend(u) => {
                udp_send_count += 1;
                daddrs.insert(u.daddr);
                dports.insert(u.dport);
                if is_external_ip(u.daddr) {
                    ext_addrs.insert(u.daddr);
                }
            }
            Event::FileOpen(f) => {
                if schema::has_write_intent(f.flags) {
                    filewrite_count += 1;
                } else {
                    fileread_count += 1;
                }
                let p = f.path.as_str();
                if !p.is_empty() {
                    if is_tmp_path(p) {
                        paths_in_tmp += 1;
                    }
                    if p.starts_with("/etc/") {
                        paths_in_etc += 1;
                    }
                    if is_sensitive_path(p) {
                        sensitive_paths += 1;
                    }
                    if is_hidden_file(p) {
                        hidden_files += 1;
                    }
                    dirs.insert(parent_dir(p));
                }
            }
            Event::DnsQuery(_) => {
                dns_query_count += 1;
            }
            _ => {}
        }
    }

    let has_full_chain = if spawn_count >= 1 && connect_count >= 1 && filewrite_count >= 1 {
        1.0
    } else {
        0.0
    };
    let span_s = ((max_ts.saturating_sub(min_ts)) as f64 / 1_000_000_000.0) as f32;
    let event_count = events.len() as f32;
    let event_rate = event_count / span_s.max(1.0);
    let time_to_first_connect_s = match first_connect_ts {
        Some(ts) => ((ts.saturating_sub(min_ts)) as f64 / 1_000_000_000.0) as f32,
        None => -1.0,
    };

    let (
        has_exec,
        img_in_tmp,
        img_in_home,
        img_in_sys,
        comm_is_shell,
        comm_is_interpreter,
        parent_is_shell,
        parent_is_webserver,
        parent_is_interpreter,
        cmdline_len_log1p,
        argc,
    ) = if let Some(ex) = first_exec {
        let img = ex.resolved_image_path();
        let parent = ex.parent_comm.as_deref().unwrap_or("");
        (
            1.0,
            if is_tmp_path(img) { 1.0 } else { 0.0 },
            if HOME_PREFIXES.iter().any(|p| img.starts_with(p)) {
                1.0
            } else {
                0.0
            },
            if SYS_PREFIXES.iter().any(|p| img.starts_with(p)) {
                1.0
            } else {
                0.0
            },
            if matches_comm_list(&ex.meta.comm, SHELL_COMMS) {
                1.0
            } else {
                0.0
            },
            if is_interpreter(&ex.meta.comm) {
                1.0
            } else {
                0.0
            },
            if !parent.is_empty() && matches_comm_list(parent, SHELL_COMMS) {
                1.0
            } else {
                0.0
            },
            if !parent.is_empty() && matches_comm_list(parent, WEBSERVER_COMMS) {
                1.0
            } else {
                0.0
            },
            if !parent.is_empty() && is_interpreter(parent) {
                1.0
            } else {
                0.0
            },
            (ex.cmdline.len() as f64).ln_1p() as f32,
            ex.argv.len() as f32,
        )
    } else {
        (0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0)
    };

    [
        spawn_count as f32,
        connect_count as f32,
        filewrite_count as f32,
        daddrs.len() as f32,
        dports.len() as f32,
        has_full_chain,
        span_s,
        event_count,
        fileread_count as f32,
        dns_query_count as f32,
        udp_send_count as f32,
        type_mask.count_ones() as f32,
        paths_in_tmp as f32,
        paths_in_etc as f32,
        sensitive_paths as f32,
        hidden_files as f32,
        dirs.len() as f32,
        ext_addrs.len() as f32,
        time_to_first_connect_s,
        event_rate,
        has_exec,
        img_in_tmp,
        img_in_home,
        img_in_sys,
        comm_is_shell,
        comm_is_interpreter,
        parent_is_shell,
        parent_is_webserver,
        parent_is_interpreter,
        cmdline_len_log1p,
        argc,
    ]
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use schema::{ConnectEvent, EventMeta, ExecEvent, FileOpenEvent, User};

    use super::*;

    fn meta(pid: u32, ts_ns: u64, comm: &str) -> EventMeta {
        EventMeta {
            pid,
            user: User::Unix {
                uid: 1000,
                gid: 1000,
            },
            timestamp_ns: ts_ns,
            comm: comm.into(),
            ..schema::fixtures::meta()
        }
    }

    #[test]
    fn empty_bus_sets_absent_connect_time() {
        let bus = EventBus::new(Duration::from_secs(60));
        let f = extract_features(&bus, 42, None);
        assert_eq!(f[EVENT_COUNT_IDX], 0.0);
        assert_eq!(f[18], -1.0);
    }

    #[test]
    fn webshell_and_sensitive_path_features_set() {
        let mut bus = EventBus::new(Duration::from_secs(60));
        bus.push(Event::Exec(ExecEvent {
            meta: meta(9, 1_000_000_000, "sh"),
            image_path: "/bin/sh".into(),
            parent_comm: Some("nginx".into()),
            cmdline: "sh\0-c\0cat /etc/shadow\0".into(),
            argv: vec!["sh".into(), "-c".into(), "cat /etc/shadow".into()],
            ..schema::fixtures::exec()
        }));
        bus.push(Event::FileOpen(FileOpenEvent {
            meta: meta(9, 2_000_000_000, "sh"),
            path: "/etc/shadow".into(),
            flags: 0, // O_RDONLY
        }));
        bus.push(Event::Connect(ConnectEvent {
            meta: meta(9, 3_000_000_000, "sh"),
            daddr: "198.51.100.10".parse().unwrap(),
            dport: 4444,
        }));

        let f = extract_features(&bus, 9, None);
        assert_eq!(f[0], 1.0, "spawn_count");
        assert_eq!(f[1], 1.0, "connect_count");
        assert_eq!(f[7], 3.0, "event_count");
        assert_eq!(f[8], 1.0, "fileread_count");
        assert_eq!(f[11], 3.0, "distinct_event_types");
        assert_eq!(f[13], 1.0, "paths_in_etc_count");
        assert_eq!(f[14], 1.0, "sensitive_path_count");
        assert_eq!(f[17], 1.0, "external_dest_count");
        assert_eq!(f[18], 2.0, "time_to_first_connect_s");
        assert_eq!(f[20], 1.0, "has_exec");
        assert_eq!(f[23], 1.0, "img_in_sys");
        assert_eq!(f[24], 1.0, "comm_is_shell");
        assert_eq!(f[27], 1.0, "parent_is_webserver");
        assert_eq!(f[30], 3.0, "argc");
    }
}
