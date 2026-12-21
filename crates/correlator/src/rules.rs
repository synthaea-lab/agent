//! Co-occurrence rules — one function per scenario, evaluated by the engine over the
//! bus's current window.

use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};

use event_window::EventBus;
use schema::{Event, EventMeta, ExecEvent, HttpRequestEvent, detection::Severity};

use crate::event::is_file_write;

/// A co-occurrence finding emitted by the correlator. Same shape as `rules::Alert`, plus
/// `trigger_event` for findings a timer emits after the fact.
#[derive(Debug, Clone)]
pub struct CorrelationAlert {
    /// ATT&CK identifier(s) of the co-occurrence pattern, e.g. `"T1059/T1071"`.
    pub technique: &'static str,
    /// Analyst-facing severity of this co-occurrence pattern (issue #615). Ranks
    /// and fuses the finding; never a response trigger (see `rules::Alert`).
    pub severity: Severity,
    /// Analyst-facing description of what co-occurred.
    pub message: String,
    /// Event that owns the finding when it is emitted later by a timer.
    pub trigger_event: Option<Box<Event>>,
}

/// The "network" leg of the co-occurrence rules: a `ConnectEvent` or a `UdpSendEvent`,
/// except sshd's address-selection probe (`connect()` to `0.0.0.0:65535` / `:::65535`),
/// which reaches no remote peer. A datagram is a C2 channel as much as a TCP connect
/// (custom UDP C2, DNS to a chosen resolver): before #253, Windows read every UDP send as
/// a `Connect`, and the bus holds one `UdpSend` per flow per second (`udp_flows`).
///
/// The probe exclusion keeps the combination rules (the dropper chain and its staging
/// half) from counting an SSH login's probe as their network leg; it uses the same
/// predicate BEACON does ([`policy::is_address_selection_probe`]), and only the probe, not
/// the whole unspecified address. The bare spawn+connect co-occurrence that the probe once
/// made SSH logins trip (#538) is no longer surfaced at all (roadmap §3,
/// `docs/correlation.md`): it is belief evidence only, carried by `BehaviorVector`.
///
/// `BehaviorVector`'s connect features neither drop the probe nor read `UdpSend`: they
/// feed the ML side, whose calibration this should not shift.
fn reaches_network_peer(event: &Event) -> bool {
    match event {
        Event::Connect(c) => !policy::is_address_selection_probe(c.daddr, c.dport),
        Event::UdpSend(u) => !policy::is_address_selection_probe(u.daddr, u.dport),
        _ => false,
    }
}

// The bare spawn+connect co-occurrence (T1059/T1071) that once surfaced here was demoted
// to belief evidence only (roadmap §3, `docs/correlation.md`): every updater and
// package-manager trips it, so it was pure noise as a surfaced alert, yet the belief
// already carries the same signal through `BehaviorVector`'s connect features. The exec
// leg still feeds the *combination* rules below (the dropper chain and its staging half),
// which require a payload file write a bare beacon never performs.

/// Returns `true` if the path looks like a downloaded payload:
/// executable/script extension or suspicious temporary location.
/// T1105 filter: avoids FPs on app caches (sentry, Chrome, Spotify…).
fn is_payload_file(path: &str) -> bool {
    let p = path.to_lowercase();
    // Extensions carrying executable code or scripts
    let suspicious_ext = p.ends_with(".exe")
        || p.ends_with(".dll")
        || p.ends_with(".bat")
        || p.ends_with(".ps1")
        || p.ends_with(".vbs")
        || p.ends_with(".hta")
        || p.ends_with(".cmd")
        || p.ends_with(".scr")
        || p.ends_with(".msi")
        || p.ends_with(".jar")
        || p.ends_with(".js")
        || p.ends_with(".jse");
    // Locations systematically used by droppers — both path grammars (review
    // finding: the shipped Linux dropper scenario writes /tmp/… with no extension,
    // and the Windows-only separators made the full-chain alert impossible).
    let suspicious_path = p.contains("\\temp\\")
        || p.contains("\\tmp\\")
        || p.contains("\\downloads\\")
        || p.contains("\\startup\\")
        || p.starts_with("/tmp/")
        || p.starts_with("/var/tmp/")
        || p.starts_with("/dev/shm/")
        || p.contains("/downloads/");
    suspicious_ext || suspicious_path
}

/// Write of a payload file: write intent AND payload path/extension.
/// The write-bit test lives in [`is_file_write`] — a single place.
///
/// `browser` is true when the pid runs a browser image `policy::is_trusted_browser_image`
/// vouches for: its own temporary files (`policy::is_browser_scratch_file`) are then not a
/// payload. Nothing else is excused, so a write elsewhere in `/tmp` still counts.
fn writes_payload_file(event: &Event, browser: bool) -> bool {
    match event {
        Event::FileOpen(f) => {
            is_file_write(event)
                && is_payload_file(&f.path)
                && !(browser && policy::is_browser_scratch_file(&f.path))
        }
        _ => false,
    }
}

/// T1105 — A process connects AND writes a payload file within the same window.
/// Staging signal: download to disk over a network connection.
/// Co-occurrence by pid, order unconstrained.
/// Filter: only files with an executable/script extension or in a temp directory
/// are considered — eliminates FPs on app caches (sentry, Chrome, Spotify…).
pub(crate) fn rule_connect_filewrite(
    pid: u32,
    generation: Option<u64>,
    bus: &EventBus,
    browser: bool,
) -> Option<CorrelationAlert> {
    let events: Vec<&Event> = bus.events_for_pid(pid, generation).collect();

    let has_connect = events.iter().any(|e| reaches_network_peer(e));
    let has_filewrite = events.iter().any(|e| writes_payload_file(e, browser));

    if has_connect && has_filewrite {
        Some(CorrelationAlert {
            technique: "T1105",
            severity: Severity::Medium,
            trigger_event: None,
            message: format!(
                "pid={pid}: network connection + file write in the same window — suspected staging"
            ),
        })
    } else {
        None
    }
}

/// T1105 (full chain) — Spawn + network connection + file write by the same pid
/// within the same window. High confidence: complete dropper (spawned, connects,
/// writes a payload to disk).
pub(crate) fn rule_spawn_connect_filewrite(
    pid: u32,
    generation: Option<u64>,
    bus: &EventBus,
    browser: bool,
) -> Option<CorrelationAlert> {
    let events: Vec<&Event> = bus.events_for_pid(pid, generation).collect();

    let has_exec = events.iter().any(|e| matches!(e, Event::Exec(_)));
    let has_connect = events.iter().any(|e| reaches_network_peer(e));
    let has_filewrite = events.iter().any(|e| writes_payload_file(e, browser));

    if has_exec && has_connect && has_filewrite {
        Some(CorrelationAlert {
            technique: "T1105/T1059/T1071",
            severity: Severity::High,
            trigger_event: None,
            message: format!(
                "pid={pid}: spawn + network connection + file write — complete dropper chain"
            ),
        })
    } else {
        None
    }
}

// The respawn+connect co-occurrence (T1059/T1071) was demoted alongside the bare
// spawn+connect (roadmap §3, `docs/correlation.md`): a respawning beacon is a
// repeated-spawn-plus-connect shape every service supervisor and package manager also
// shows, so it was a surfaced false positive. The belief still accumulates it — the
// engine judges the whole (ppid, comm) entity as one process
// (`judge_entity_as_one_process`), so a real respawning beacon's connect count feeds
// `BehaviorVector` exactly as a single reconnecting process would.

/// T1048.003 / T1071.004 — data exfiltration or C2 tunnelled over DNS. A single
/// process issues many DNS queries in the window that share one parent domain but
/// each carry a distinct leftmost label that is both long and high-entropy — the
/// shape of data chunked and base32/hex-encoded into subdomains (`iodine`, `dnscat2`,
/// `DNSExfiltrator`). Co-occurrence by pid, order unconstrained.
///
/// Only DNS telemetry feeds this today (Windows ETW DNS-Client, EID 3008); the rule
/// itself is source-agnostic and will pick up a Linux DNS sensor unchanged.
///
/// Parent-domain grouping is a plain "last two labels" split — it over-groups under
/// multi-part public suffixes (`co.uk`, `s3.amazonaws.com`), which only makes the
/// rule *less* likely to fire (queries scattered across sibling parents), never a
/// false positive. A real public-suffix list is deferred (issue tracked with the
/// rest of the DNS work).
///
/// Thresholds (Nikolas, 2026-09-07): entropy > 3.5 bits/char on the leftmost label,
/// label length > 30, N >= 10 distinct such subdomains under one parent within the
/// window. To be re-tuned against a lab capture.
const DNS_TUNNEL_MIN_QUERIES: usize = 10;
const DNS_TUNNEL_LABEL_MIN_LEN: usize = 30;
const DNS_TUNNEL_LABEL_MIN_ENTROPY: f64 = 3.5;

// ── New-telemetry rules (AssemblyLoad, SmbConnect) ───────────────────────────

/// T1055/T1620 — In-memory .NET assembly loaded by a process that also opens a
/// network connection within the same window. Classic execute-assembly → C2
/// pattern (Cobalt Strike's `execute-assembly`, `SharpC2`, etc.): the implant
/// loads an unsigned assembly from memory, runs it, and calls back over TCP.
///
/// The rule fires on (`AssemblyLoad` + `Connect`) co-occurrence by pid; order is
/// unconstrained because beaconing may start before the assembly is invoked
/// (pre-staged implant) or immediately after (on-demand loader).
///
/// Noise guard: `DotNETRuntime` EID 154 is already filtered to dynamic
/// (in-memory) assemblies by the sensor — file-backed .NET loads never reach
/// the bus, so no additional filter is needed here.
pub(crate) fn rule_assembly_connect(
    pid: u32,
    generation: Option<u64>,
    bus: &EventBus,
) -> Option<CorrelationAlert> {
    let events: Vec<&Event> = bus.events_for_pid(pid, generation).collect();

    let has_assembly = events.iter().any(|e| matches!(e, Event::AssemblyLoad(_)));
    let has_connect = events.iter().any(|e| reaches_network_peer(e));

    if has_assembly && has_connect {
        let assembly_name = events.iter().find_map(|e| {
            if let Event::AssemblyLoad(a) = e {
                Some(a.assembly_name.as_str())
            } else {
                None
            }
        });
        Some(CorrelationAlert {
            technique: "T1055/T1620",
            severity: Severity::High,
            trigger_event: None,
            message: format!(
                "pid={pid}: in-memory .NET assembly + network connection — suspected execute-assembly C2{}",
                assembly_name
                    .map(|n| format!(" (assembly: {n})"))
                    .unwrap_or_default()
            ),
        })
    } else {
        None
    }
}

/// T1021.002 — A process spawns (`ExecEvent`) AND connects to a remote SMB server
/// within the same window. Covers psexec-style lateral movement: the attacker
/// starts a process (psexec, cmd, net, wmic) and it immediately connects over SMB.
///
/// Correlation is by pid: the exec and the SMB connection must come from the same
/// process, not a parent/child pair — psexec initiates both from the same pid.
pub(crate) fn rule_exec_smb(
    pid: u32,
    generation: Option<u64>,
    bus: &EventBus,
) -> Option<CorrelationAlert> {
    let events: Vec<&Event> = bus.events_for_pid(pid, generation).collect();

    let has_exec = events.iter().any(|e| matches!(e, Event::Exec(_)));
    let has_smb = events.iter().any(|e| matches!(e, Event::SmbConnect(_)));

    if has_exec && has_smb {
        let server = events.iter().find_map(|e| {
            if let Event::SmbConnect(s) = e {
                Some(s.server_name.as_str())
            } else {
                None
            }
        });
        Some(CorrelationAlert {
            technique: "T1021.002",
            severity: Severity::Medium,
            trigger_event: None,
            message: format!(
                "pid={pid}: process spawn + SMB connection — suspected lateral movement{}",
                server
                    .map(|s| format!(" (server: {s})"))
                    .unwrap_or_default()
            ),
        })
    } else {
        None
    }
}

/// T1021.002/T1055 — An in-memory .NET assembly AND an SMB connection from the same
/// pid within the window. This is the hardest-to-detect lateral movement pattern:
/// a fileless implant (no exe on disk) that moves laterally over SMB. Examples:
/// Cobalt Strike `jump psexec` via `SharpWMI`, Metasploit psexec via in-memory PE.
///
/// Unlike `rule_exec_smb`, there is no `ExecEvent` requirement — the implant may
/// already be injected and only emits an `AssemblyLoad`. The combination
/// (`AssemblyLoad`, `SmbConnect`) by the same pid is a high-confidence signal with
/// virtually no legitimate equivalent.
pub(crate) fn rule_assembly_smb(
    pid: u32,
    generation: Option<u64>,
    bus: &EventBus,
) -> Option<CorrelationAlert> {
    let events: Vec<&Event> = bus.events_for_pid(pid, generation).collect();

    let has_assembly = events.iter().any(|e| matches!(e, Event::AssemblyLoad(_)));
    let has_smb = events.iter().any(|e| matches!(e, Event::SmbConnect(_)));

    if has_assembly && has_smb {
        let assembly_name = events.iter().find_map(|e| {
            if let Event::AssemblyLoad(a) = e {
                Some(a.assembly_name.as_str())
            } else {
                None
            }
        });
        let server = events.iter().find_map(|e| {
            if let Event::SmbConnect(s) = e {
                Some(s.server_name.as_str())
            } else {
                None
            }
        });
        Some(CorrelationAlert {
            technique: "T1021.002/T1055",
            severity: Severity::High,
            trigger_event: None,
            message: format!(
                "pid={pid}: in-memory .NET assembly + SMB connection — suspected fileless lateral movement{}{}",
                assembly_name
                    .map(|n| format!(" (assembly: {n})"))
                    .unwrap_or_default(),
                server.map(|s| format!(" → {s}")).unwrap_or_default()
            ),
        })
    } else {
        None
    }
}

/// Shannon entropy of `s` in bits per character (0.0 for the empty string).
/// Encoded payload labels land around 4–5 bits/char (base32 ≈ 5 max); dictionary
/// hostnames and CDN hashes sit well below `DNS_TUNNEL_LABEL_MIN_ENTROPY`.
fn shannon_entropy(s: &str) -> f64 {
    if s.is_empty() {
        return 0.0;
    }
    let mut counts: HashMap<char, usize> = HashMap::new();
    for c in s.chars() {
        *counts.entry(c).or_insert(0) += 1;
    }
    let len = s.chars().count() as f64;
    counts
        .values()
        .map(|&n| {
            let p = n as f64 / len;
            -p * p.log2()
        })
        .sum()
}

/// `("aGVsbG8", "example.com")` for `aGVsbG8.example.com`; `None` when the name has
/// fewer than three labels (nothing to encode data into) or is malformed.
fn split_leftmost_label(query: &str) -> Option<(&str, String)> {
    let name = query.trim_end_matches('.');
    let labels: Vec<&str> = name.split('.').filter(|l| !l.is_empty()).collect();
    if labels.len() < 3 {
        return None;
    }
    let leftmost = labels[0];
    let parent = labels[labels.len() - 2..].join(".");
    Some((leftmost, parent))
}

fn is_tunnel_like_label(label: &str) -> bool {
    label.len() > DNS_TUNNEL_LABEL_MIN_LEN
        && shannon_entropy(&label.to_ascii_lowercase()) > DNS_TUNNEL_LABEL_MIN_ENTROPY
}

pub(crate) fn rule_dns_exfil(
    pid: u32,
    generation: Option<u64>,
    bus: &EventBus,
) -> Option<CorrelationAlert> {
    let comm = bus
        .events_for_pid(pid, generation)
        .last()
        .map(|e| e.meta().comm.clone())?;

    // parent domain → set of distinct tunnel-like leftmost labels seen under it.
    let mut per_parent: HashMap<String, HashSet<String>> = HashMap::new();
    for event in bus.events_for_pid(pid, generation) {
        let Event::DnsQuery(dns) = event else {
            continue;
        };
        let Some((label, parent)) = split_leftmost_label(&dns.query) else {
            continue;
        };
        if is_tunnel_like_label(label) {
            per_parent
                .entry(parent)
                .or_default()
                .insert(label.to_ascii_lowercase());
        }
    }

    let (parent, labels) = per_parent
        .into_iter()
        .max_by_key(|(_, labels)| labels.len())?;
    let count = labels.len();
    if count >= DNS_TUNNEL_MIN_QUERIES {
        Some(CorrelationAlert {
            technique: "T1048.003/T1071.004",
            severity: Severity::Medium,
            trigger_event: None,
            message: format!(
                "pid={pid} comm={comm}: {count} distinct high-entropy subdomains of {parent} \
                 within the window — suspected DNS tunnelling / exfiltration"
            ),
        })
    } else {
        None
    }
}

/// Names of web-serving processes whose direct-child shell is the web-shell signal.
/// The same set `rules` uses for its stateless T1059 rule (#478 level 1), repeated
/// here because those constants are crate-private.
const WEB_SERVER_COMMS: &[&str] = &["nginx", "apache2", "httpd", "lighttpd", "php-cgi"];
/// Prefix-matched, like `rules`: php-fpm's `comm` carries the PHP version on
/// Debian/Ubuntu (`php-fpm8.3`) and none on RHEL/Fedora.
const WEB_SERVER_COMM_PREFIXES: &[&str] = &["php-fpm"];
const SHELL_NAMES: &[&str] = &["sh", "bash", "dash", "zsh", "ash"];

/// True for a shell exec whose direct parent is a web server: what a web shell's
/// `system()`/`exec()` call looks like to the exec sensor.
pub(crate) fn is_web_server_shell(exec: &schema::ExecEvent) -> bool {
    let Some(parent) = exec.parent_comm.as_deref() else {
        return false;
    };
    let parent_is_web = WEB_SERVER_COMMS.contains(&parent)
        || WEB_SERVER_COMM_PREFIXES
            .iter()
            .any(|p| parent.starts_with(p));
    let name = exec
        .image_path
        .rsplit('/')
        .next()
        .unwrap_or(&exec.image_path);
    parent_is_web && SHELL_NAMES.contains(&name)
}

/// The initial wait is short so shell execution is visible promptly. The generic case
/// remains eligible for a late access-log completion for five minutes, bounded by the
/// engine's pending-shell capacity. Kept short on purpose: on an Internet-facing site
/// signature-matching scanner requests arrive all the time, and the longer the window the
/// more likely the "completion" names a probe that has nothing to do with the shell (#807
/// review). The completion alert says it is unverified for the same reason.
pub(crate) const WEB_SHELL_GRACE_NS: u64 = 3_000_000_000;
pub(crate) const WEB_SHELL_LATE_REQUEST_NS: u64 = 300_000_000_000;

/// Build either the initial request-paired/generic T1505.003 alert, or its late
/// access-log completion. Application log records are stamped when read, so a long
/// request can be observed well after its child shell starts. The matched parameter
/// value is never included.
pub(crate) fn rule_web_request_shell(
    exec: &ExecEvent,
    request: Option<&HttpRequestEvent>,
    completion: bool,
) -> CorrelationAlert {
    let meta = &exec.meta;
    let message = if let Some(request) = request {
        let delta_s = request.meta.timestamp_ns.saturating_sub(meta.timestamp_ns) / 1_000_000_000;
        let client = request
            .client
            .map_or_else(|| "unknown".to_owned(), |c| c.to_string());
        let param = request
            .evidence
            .as_ref()
            .map_or_else(String::new, |ev| format!(" param={}", ev.param));
        let lead = if completion {
            "late access-log request read after the generic shell alert (unverified: it may be              unrelated, scanner traffic arrives all the time), shell spawned by a web server"
        } else {
            "shell spawned by a web server"
        };
        format!(
            "pid={} comm={} parent={}: {lead} {delta_s}s after a {:?} request \
             ({} {}{param}, status {}, client {client}) - suspected web shell or \
             exploited web application",
            meta.pid,
            meta.comm,
            exec.parent_comm.as_deref().unwrap_or("?"),
            request.signature,
            request.method.as_deref().unwrap_or("?"),
            request.path,
            request.status,
        )
    } else {
        format!(
            "pid={} comm={} parent={}: shell spawned by a web server; no matching \
             access-log request has been read yet",
            meta.pid,
            meta.comm,
            exec.parent_comm.as_deref().unwrap_or("?"),
        )
    };
    CorrelationAlert {
        technique: "T1505.003",
        severity: Severity::High,
        message,
        trigger_event: Some(Box::new(Event::Exec(exec.clone()))),
    }
}

/// Whether a line read from the access log falls after the shell and within the
/// bounded late-completion retention.
pub(crate) fn web_request_is_after_shell(
    shell_meta: &EventMeta,
    request: &HttpRequestEvent,
) -> bool {
    request.meta.timestamp_ns >= shell_meta.timestamp_ns
        && request.meta.timestamp_ns - shell_meta.timestamp_ns <= WEB_SHELL_LATE_REQUEST_NS
}

/// Stable ordering for requests observed at the same instant; no arrival-order dependence.
pub(crate) fn web_request_key(
    request: &HttpRequestEvent,
) -> (u64, &str, u16, &str, String, String) {
    (
        request.meta.timestamp_ns,
        request.path.as_str(),
        request.status,
        request.method.as_deref().unwrap_or(""),
        format!("{:?}", request.signature),
        request
            .client
            .map_or_else(|| "unknown".to_owned(), |c| c.to_string()),
    )
}

/// Legitimate clients that routinely read local credential material and connect to
/// external hosts (SSH, cloud CLIs, git, rsync, Kerberos/SSSD).
const CREDENTIAL_EGRESS_ALLOWED_COMMS: &[&str] = &[
    "ssh", "scp", "sftp", "git", "aws", "kubectl", "gcloud", "az", "kinit", "sshd", "sssd", "rsync",
];

fn is_proc_pid_token(segment: &str) -> bool {
    segment == "self"
        || segment == "thread-self"
        || (!segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()))
}

/// Lexically normalizes a POSIX `/`-separated path: resolves `.`, `..`, empty segments,
/// and any nested `/proc/<pid|self|thread-self>/root/` or `/proc/<pid>/task/<tid>/root/`
/// aliases so obfuscated paths cannot bypass correlator path checks.
fn normalize_lexical_path(path: &str) -> String {
    if !path.contains('/') {
        return path.to_string();
    }
    let mut segments: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    if path.starts_with('/') {
        let mut slice = segments.as_slice();
        loop {
            if let ["proc", pid, "root", rest @ ..] = slice
                && is_proc_pid_token(pid)
            {
                slice = rest;
                continue;
            }
            if let ["proc", pid, "task", tid, "root", rest @ ..] = slice
                && is_proc_pid_token(pid)
                && !tid.is_empty()
                && tid.bytes().all(|b| b.is_ascii_digit())
            {
                slice = rest;
                continue;
            }
            break;
        }
        format!("/{}", slice.join("/"))
    } else {
        segments.join("/")
    }
}

fn is_sensitive_credential_path(path: &str) -> bool {
    let normalized = normalize_lexical_path(path);
    if matches!(
        normalized.as_str(),
        "/etc/shadow"
            | "/etc/gshadow"
            | "/etc/kubernetes/admin.conf"
            | "/etc/krb5.keytab"
            | "/var/run/secrets/kubernetes.io/serviceaccount/token"
            | "/run/secrets/kubernetes.io/serviceaccount/token"
    ) {
        return true;
    }
    // Kubernetes secret mounts also expose the token via `..data/token` or `..<ts>/token`.
    if (normalized.starts_with("/var/run/secrets/kubernetes.io/serviceaccount/")
        || normalized.starts_with("/run/secrets/kubernetes.io/serviceaccount/"))
        && normalized.ends_with("/token")
    {
        return true;
    }
    if (normalized.contains("/.ssh/id_") || normalized.starts_with(".ssh/id_"))
        && !normalized.ends_with(".pub")
    {
        return true;
    }
    normalized.ends_with("/.aws/credentials")
        || normalized == ".aws/credentials"
        || normalized.contains("/tmp/krb5cc_")
}

fn is_external_ip(ip: IpAddr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false;
    }
    match ip {
        IpAddr::V4(v4) => !v4.is_private() && !v4.is_link_local(),
        IpAddr::V6(v6) => !v6.is_unique_local() && !v6.is_unicast_link_local(),
    }
}

/// T1552.001 / T1041 — A non-allowlisted process reads a high-sensitivity credential file
/// (`/etc/shadow`, SSH private key, AWS credentials, Kubernetes `ServiceAccount` token or
/// admin kubeconfig, Kerberos keytab/ccache) AND opens an external (public-IP) outbound
/// network connection within the same correlation window.
pub(crate) fn rule_credential_read_external_egress(
    pid: u32,
    generation: Option<u64>,
    bus: &EventBus,
) -> Option<CorrelationAlert> {
    let events: Vec<&Event> = bus.events_for_pid(pid, generation).collect();

    let mut cred_path: Option<(&str, &str)> = None;
    let mut external_peer: Option<(IpAddr, u16)> = None;

    for event in events {
        let comm = event.meta().comm.as_str();
        if CREDENTIAL_EGRESS_ALLOWED_COMMS.contains(&comm) {
            return None;
        }
        match event {
            Event::FileOpen(fo)
                if cred_path.is_none() && is_sensitive_credential_path(&fo.path) =>
            {
                cred_path = Some((comm, fo.path.as_str()));
            }
            Event::Connect(conn) if external_peer.is_none() && is_external_ip(conn.daddr) => {
                external_peer = Some((conn.daddr, conn.dport));
            }
            _ => {}
        }
    }

    let ((comm, path), (daddr, dport)) = (cred_path?, external_peer?);
    Some(CorrelationAlert {
        technique: "T1552.001/T1041",
        severity: Severity::High,
        trigger_event: None,
        message: format!(
            "pid={pid} comm={comm}: sensitive credential read ({path}) + external network connection ({daddr}:{dport}) in the same window — suspected credential exfiltration"
        ),
    })
}

/// Processes allowed to combine external connections with persistence writes (e.g., config
/// management or SSH daemon) without raising the Layer 6 network-to-persistence chain.
const PERSISTENCE_CONNECT_ALLOWED_COMMS: &[&str] = &[
    "sshd",
    "systemd",
    "cloud-init",
    "ansible",
    "ansible-playboo",
    "puppet",
    "chef-client",
];

/// High-signal Linux persistence paths (both root and non-root) watched by
/// [`rule_external_connect_persistence`].
const CORRELATOR_PERSISTENCE_PATTERNS: &[&str] = &[
    ".bashrc",
    ".zshrc",
    "/.profile",
    ".bash_profile",
    ".ssh/authorized_keys",
    "/etc/cron.d/",
    "/etc/crontab",
    "/var/spool/cron/",
    "/etc/systemd/system/",
    "/systemd/user/",
    "/etc/ld.so.preload",
    "/.config/autostart/",
];

/// Linux `O_WRONLY | O_RDWR | O_CREAT | O_TRUNC` write-intent mask for `FileOpenEvent::flags`.
const LINUX_WRITE_INTENT_MASK: u32 = 0o1 | 0o2 | 0o100 | 0o1000;

fn is_persistence_write_event(event: &Event) -> Option<&str> {
    match event {
        Event::FileOpen(fo) if (fo.flags & LINUX_WRITE_INTENT_MASK) != 0 => {
            persistence_path(&fo.path)
        }
        // A `RENAME_EXCHANGE` puts each file where the other was: `old_path` is a destination
        // too, which a plain rename's is not.
        Event::FileRename(fr) => persistence_path(&fr.new_path).or_else(|| {
            fr.exchange
                .then(|| persistence_path(&fr.old_path))
                .flatten()
        }),
        _ => None,
    }
}

/// `path` itself when it is in one of [`CORRELATOR_PERSISTENCE_PATTERNS`], read lexically.
fn persistence_path(path: &str) -> Option<&str> {
    let normalized = normalize_lexical_path(path);
    let candidate = if normalized.starts_with('/') {
        normalized
    } else if path.starts_with("../") || path == ".profile" {
        format!("/{normalized}")
    } else {
        normalized
    };
    CORRELATOR_PERSISTENCE_PATTERNS
        .iter()
        .any(|pat| candidate.contains(pat))
        .then_some(path)
}

/// T1071 / T1546 — A non-allowlisted process opens an external (public-IP) network
/// connection AND writes to a Linux persistence location (root or non-root: `.bashrc`,
/// `.ssh/authorized_keys`, cron, systemd unit/user unit, `/etc/ld.so.preload`, XDG autostart)
/// within the same correlation window.
pub(crate) fn rule_external_connect_persistence(
    pid: u32,
    generation: Option<u64>,
    bus: &EventBus,
) -> Option<CorrelationAlert> {
    let events: Vec<&Event> = bus.events_for_pid(pid, generation).collect();

    let mut persist_path: Option<(&str, &str)> = None;
    let mut external_peer: Option<(IpAddr, u16)> = None;

    for event in events {
        let comm = event.meta().comm.as_str();
        if PERSISTENCE_CONNECT_ALLOWED_COMMS.contains(&comm) {
            return None;
        }
        if persist_path.is_none()
            && let Some(path) = is_persistence_write_event(event)
        {
            persist_path = Some((comm, path));
        }
        if external_peer.is_none()
            && let Event::Connect(conn) = event
            && is_external_ip(conn.daddr)
        {
            external_peer = Some((conn.daddr, conn.dport));
        }
    }

    let ((comm, path), (daddr, dport)) = (persist_path?, external_peer?);
    Some(CorrelationAlert {
        technique: "T1071/T1546",
        severity: Severity::High,
        trigger_event: None,
        message: format!(
            "pid={pid} comm={comm}: external network connection ({daddr}:{dport}) + persistence write ({path}) in the same window"
        ),
    })
}

/// Ephemeral / world-writable staging directories on Linux from which compiled implants
/// and droppers commonly execute before phoning home.
const TEMP_EXEC_PREFIXES: &[&str] = &["/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/"];

/// Build/dev tool comms that legitimately execute ephemeral binaries from `/tmp` while
/// contacting external registries or endpoints.
const TEMP_EXEC_EGRESS_ALLOWED_COMMS: &[&str] = &[
    "go", "cargo", "rustc", "gcc", "cc", "clang", "pip", "pip3", "npm", "node", "pytest",
];

/// T1059 / T1071 — A process executes a binary located in an ephemeral staging directory
/// (`/tmp/`, `/var/tmp/`, `/dev/shm/`, `/run/shm/`) AND opens an external (public-IP)
/// network connection within the same correlation window.
pub(crate) fn rule_temp_exec_external_egress(
    pid: u32,
    generation: Option<u64>,
    bus: &EventBus,
) -> Option<CorrelationAlert> {
    let events: Vec<&Event> = bus.events_for_pid(pid, generation).collect();

    let mut temp_exec: Option<(&str, &str)> = None;
    let mut external_peer: Option<(IpAddr, u16)> = None;

    for event in events {
        let comm = event.meta().comm.as_str();
        if TEMP_EXEC_EGRESS_ALLOWED_COMMS.contains(&comm) {
            return None;
        }
        match event {
            Event::Exec(exec) if temp_exec.is_none() => {
                let normalized = normalize_lexical_path(&exec.image_path);
                if TEMP_EXEC_PREFIXES
                    .iter()
                    .any(|prefix| normalized.starts_with(prefix))
                {
                    temp_exec = Some((comm, exec.image_path.as_str()));
                }
            }
            Event::Connect(conn) if external_peer.is_none() && is_external_ip(conn.daddr) => {
                external_peer = Some((conn.daddr, conn.dport));
            }
            _ => {}
        }
    }

    let ((comm, path), (daddr, dport)) = (temp_exec?, external_peer?);
    Some(CorrelationAlert {
        technique: "T1059/T1071",
        severity: Severity::High,
        trigger_event: None,
        message: format!(
            "pid={pid} comm={comm}: execution from staging path ({path}) + external network connection ({daddr}:{dport}) in the same window"
        ),
    })
}

#[cfg(test)]
mod credential_egress_tests {
    use std::time::Duration;

    use event_window::EventBus;
    use schema::{ConnectEvent, Event, EventMeta, FileOpenEvent, User};

    use super::rule_credential_read_external_egress;

    fn meta(pid: u32, comm: &str, ts: u64) -> EventMeta {
        EventMeta {
            pid,
            ppid: 1000,
            user: User::Unix {
                uid: 1000,
                gid: 1000,
            },
            timestamp_ns: ts,
            comm: comm.to_string(),
            process_generation: Some(42),
            parent_process_generation: Some(1),
            container: None,
        }
    }

    fn open(pid: u32, comm: &str, path: &str, ts: u64) -> Event {
        Event::FileOpen(FileOpenEvent {
            meta: meta(pid, comm, ts),
            path: path.to_string(),
            flags: 0,
        })
    }

    fn connect(pid: u32, comm: &str, daddr: &str, dport: u16, ts: u64) -> Event {
        Event::Connect(ConnectEvent {
            meta: meta(pid, comm, ts),
            daddr: daddr.parse().expect("valid IP literal"),
            dport,
        })
    }

    #[test]
    fn fires_on_credential_read_plus_external_connect() {
        let mut bus = EventBus::new(Duration::from_secs(60));
        bus.push(open(500, "syncd", "/home/alice/.aws/credentials", 1_000));
        bus.push(connect(500, "syncd", "198.51.100.77", 443, 2_000));
        let alert = rule_credential_read_external_egress(500, Some(42), &bus)
            .expect("should alert on credential read + external egress");
        assert_eq!(alert.technique, "T1552.001/T1041");
        assert!(alert.message.contains("/home/alice/.aws/credentials"));
        assert!(alert.message.contains("198.51.100.77:443"));
    }

    #[test]
    fn ignores_private_and_loopback_destinations() {
        let mut bus = EventBus::new(Duration::from_secs(60));
        bus.push(open(501, "syncd", "/etc/shadow", 1_000));
        bus.push(connect(501, "syncd", "127.0.0.1", 8080, 2_000));
        bus.push(connect(501, "syncd", "10.0.0.5", 443, 3_000));
        assert!(rule_credential_read_external_egress(501, Some(42), &bus).is_none());
    }

    #[test]
    fn ignores_allowlisted_credential_clients() {
        let mut bus = EventBus::new(Duration::from_secs(60));
        bus.push(open(502, "ssh", "/home/alice/.ssh/id_ed25519", 1_000));
        bus.push(connect(502, "ssh", "198.51.100.77", 22, 2_000));
        assert!(rule_credential_read_external_egress(502, Some(42), &bus).is_none());
    }

    #[test]
    fn ignores_public_ssh_keys() {
        let mut bus = EventBus::new(Duration::from_secs(60));
        bus.push(open(
            503,
            "python3",
            "/home/alice/.ssh/id_ed25519.pub",
            1_000,
        ));
        bus.push(connect(503, "python3", "198.51.100.77", 443, 2_000));
        assert!(rule_credential_read_external_egress(503, Some(42), &bus).is_none());
    }
}

#[cfg(test)]
mod linux_lot2_correlation_tests {
    use std::time::Duration;

    use event_window::EventBus;
    use schema::{ConnectEvent, Event, EventMeta, FileOpenEvent, FileRenameEvent, User};

    use super::{rule_external_connect_persistence, rule_temp_exec_external_egress};

    fn meta(pid: u32, comm: &str, ts: u64) -> EventMeta {
        EventMeta {
            pid,
            ppid: 1000,
            user: User::Unix {
                uid: 1000,
                gid: 1000,
            },
            timestamp_ns: ts,
            comm: comm.to_string(),
            process_generation: Some(99),
            parent_process_generation: Some(1),
            container: None,
        }
    }

    fn connect(pid: u32, comm: &str, daddr: &str, dport: u16, ts: u64) -> Event {
        Event::Connect(ConnectEvent {
            meta: meta(pid, comm, ts),
            daddr: daddr.parse().expect("valid IP literal"),
            dport,
        })
    }

    #[test]
    fn alerts_on_external_connect_plus_non_root_persistence_write() {
        let mut bus = EventBus::new(Duration::from_secs(60));
        bus.push(connect(600, "bash", "198.51.100.42", 4444, 1_000));
        bus.push(Event::FileOpen(FileOpenEvent {
            meta: meta(600, "bash", 2_000),
            path: "/home/alice/.bashrc".to_string(),
            flags: 0o101, // O_WRONLY | O_CREAT
        }));
        let alert = rule_external_connect_persistence(600, Some(99), &bus)
            .expect("should alert on external connect + .bashrc write");
        assert_eq!(alert.technique, "T1071/T1546");
        assert!(alert.message.contains("/home/alice/.bashrc"));
    }

    #[test]
    fn ignores_readonly_open_or_private_ip_for_persistence_chain() {
        let mut bus = EventBus::new(Duration::from_secs(60));
        bus.push(connect(601, "bash", "198.51.100.42", 443, 1_000));
        bus.push(Event::FileOpen(FileOpenEvent {
            meta: meta(601, "bash", 2_000),
            path: "/home/alice/.bashrc".to_string(),
            flags: 0, // O_RDONLY
        }));
        assert!(rule_external_connect_persistence(601, Some(99), &bus).is_none());

        let mut bus2 = EventBus::new(Duration::from_secs(60));
        bus2.push(connect(602, "bash", "10.0.0.10", 443, 1_000));
        bus2.push(Event::FileRename(FileRenameEvent {
            meta: meta(602, "bash", 2_000),
            old_path: "/tmp/keys.tmp".to_string(),
            new_path: "/home/alice/.ssh/authorized_keys".to_string(),
            exchange: false,
            executable_path: None,
        }));
        assert!(rule_external_connect_persistence(602, Some(99), &bus2).is_none());
    }

    /// An external connection, then `.ssh/authorized_keys` swapped with a staged file by
    /// `renameat2`, `authorized_keys` as `old_path`: only an exchange puts the staged file there.
    fn connect_then_swap_authorized_keys(pid: u32, exchange: bool) -> EventBus {
        let mut bus = EventBus::new(Duration::from_secs(60));
        bus.push(connect(pid, "bash", "198.51.100.42", 443, 1_000));
        bus.push(Event::FileRename(FileRenameEvent {
            meta: meta(pid, "bash", 2_000),
            old_path: "/home/alice/.ssh/authorized_keys".to_string(),
            new_path: "/tmp/keys.tmp".to_string(),
            exchange,
            executable_path: None,
        }));
        bus
    }

    #[test]
    fn a_rename_exchange_onto_a_persistence_path_completes_the_network_to_persistence_chain() {
        let bus = connect_then_swap_authorized_keys(603, true);
        let alert = rule_external_connect_persistence(603, Some(99), &bus)
            .expect("the swapped-in file is now authorized_keys");
        assert!(alert.message.contains("/home/alice/.ssh/authorized_keys"));
    }

    #[test]
    fn the_same_rename_without_the_exchange_flag_moves_the_file_away_and_does_not() {
        let bus = connect_then_swap_authorized_keys(604, false);
        assert!(rule_external_connect_persistence(604, Some(99), &bus).is_none());
    }

    fn exec_event(pid: u32, comm: &str, image_path: &str, ts: u64) -> Event {
        let mut ev = schema::fixtures::exec();
        ev.meta = meta(pid, comm, ts);
        ev.image_path = image_path.to_string();
        ev.cmdline = image_path.to_string();
        ev.argv = vec![image_path.to_string()];
        Event::Exec(ev)
    }

    #[test]
    fn alerts_on_temp_staging_exec_plus_external_egress() {
        let mut bus = EventBus::new(Duration::from_secs(60));
        bus.push(exec_event(700, "implant", "/dev/shm/implant", 1_000));
        bus.push(connect(700, "implant", "203.0.113.9", 443, 2_000));
        let alert = rule_temp_exec_external_egress(700, Some(99), &bus)
            .expect("should alert on /dev/shm exec + external egress");
        assert_eq!(alert.technique, "T1059/T1071");
        assert!(alert.message.contains("/dev/shm/implant"));
    }

    #[test]
    fn ignores_allowlisted_build_tools_and_standard_paths_for_temp_exec() {
        let mut bus = EventBus::new(Duration::from_secs(60));
        bus.push(exec_event(701, "go", "/tmp/go-build123/main", 1_000));
        bus.push(connect(701, "go", "203.0.113.9", 443, 2_000));
        assert!(rule_temp_exec_external_egress(701, Some(99), &bus).is_none());
    }

    #[test]
    fn catches_obfuscated_dotdot_and_proc_root_paths_in_correlator_rules() {
        let mut bus = EventBus::new(Duration::from_secs(60));
        bus.push(connect(710, "bash", "198.51.100.42", 4444, 1_000));
        bus.push(Event::FileOpen(FileOpenEvent {
            meta: meta(710, "bash", 2_000),
            path: "/proc/self/root/etc/foo/../cron.d/evil".to_string(),
            flags: 0o101,
        }));
        assert!(rule_external_connect_persistence(710, Some(99), &bus).is_some());

        let mut bus2 = EventBus::new(Duration::from_secs(60));
        bus2.push(exec_event(
            711,
            "implant",
            "/var/../dev/shm/./implant",
            1_000,
        ));
        bus2.push(connect(711, "implant", "203.0.113.9", 443, 2_000));
        assert!(rule_temp_exec_external_egress(711, Some(99), &bus2).is_some());

        let mut bus3 = EventBus::new(Duration::from_secs(60));
        bus3.push(Event::FileOpen(FileOpenEvent {
            meta: meta(712, "syncd", 1_000),
            path: "/proc/self/root/proc/self/task/1234/root/etc/foo/../shadow".to_string(),
            flags: 0,
        }));
        bus3.push(connect(712, "syncd", "198.51.100.77", 443, 2_000));
        assert!(super::rule_credential_read_external_egress(712, Some(99), &bus3).is_some());

        let mut bus4 = EventBus::new(Duration::from_secs(60));
        bus4.push(Event::FileOpen(FileOpenEvent {
            meta: meta(713, "syncd", 1_000),
            path: "/var/run/secrets/kubernetes.io/serviceaccount/..data/token".to_string(),
            flags: 0,
        }));
        bus4.push(connect(713, "syncd", "198.51.100.77", 443, 2_000));
        assert!(super::rule_credential_read_external_egress(713, Some(99), &bus4).is_some());
    }
}
