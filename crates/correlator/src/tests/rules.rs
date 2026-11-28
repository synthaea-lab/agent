//! Co-occurrence rule tests (R1 spawn+connect … R4 respawn+connect), including
//! the once-per-window and masquerade regression tests.

use super::*;
use crate::CorrelationAlert;

#[test]
fn spawn_then_connect_same_pid_alerts() {
    let mut engine = CorrelationEngine::new();
    let alerts = engine.on_event(exec_event(1234, 1_000_000_000));
    assert!(alerts.is_empty());

    let alerts = engine.on_event(connect_event(1234, 2_000_000_000));
    assert_eq!(alerts.len(), 1);
    assert_eq!(alerts[0].technique, "T1059/T1071");
}

#[test]
fn connect_without_spawn_does_not_alert() {
    let mut engine = CorrelationEngine::new();
    let alerts = engine.on_event(connect_event(5678, 1_000_000_000));
    assert!(alerts.is_empty());
}

#[test]
fn different_pids_do_not_correlate() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(1111, 1_000_000_000));
    let alerts = engine.on_event(connect_event(2222, 2_000_000_000));
    assert!(alerts.is_empty());
}

#[test]
fn recycled_pid_does_not_join_the_old_exec_or_suppress_a_new_alert() {
    let mut engine = CorrelationEngine::new();
    let old_exec = stamped(exec_event(1234, 1_000_000_000), 1);
    engine.on_event(old_exec);
    let old_connect = stamped(connect_event(1234, 2_000_000_000), 1);
    let old_alerts = engine.on_event(old_connect);
    assert!(old_alerts.iter().any(|a| a.technique == "T1059/T1071"));

    let new_connect = stamped(connect_event(1234, 3_000_000_000), 2);
    let early_alerts = engine.on_event(new_connect);
    assert!(
        early_alerts.is_empty(),
        "old exec must not join new connect"
    );
    let vector = engine.behavior_vector_for_pid(1234, Some(2)).unwrap();
    assert_eq!(vector.has_exec, 0.0);
    assert_eq!(vector.connect_count, 1.0);

    let new_exec = stamped(exec_event(1234, 4_000_000_000), 2);
    let new_alerts = engine.on_event(new_exec);
    assert!(
        new_alerts.iter().any(|a| a.technique == "T1059/T1071"),
        "the first incarnation's fired record must not suppress the second: {new_alerts:?}"
    );
}

#[test]
fn recycled_pid_does_not_inherit_a_masquerade_flag() {
    let mut engine = CorrelationEngine::new();
    let mut old_exec = exec_event(4000, 1_000_000_000);
    exec_set_comm_and_path(&mut old_exec, "svchost.exe", "/tmp/svchost.exe");
    engine.on_event(stamped(old_exec, 1));

    let mut new_exec = exec_event(4000, 2_000_000_000);
    exec_set_comm_and_path(
        &mut new_exec,
        "svchost.exe",
        "C:\\Windows\\System32\\svchost.exe",
    );
    engine.on_event(stamped(new_exec, 2));
    let mut connect = connect_event(4000, 3_000_000_000);
    if let Event::Connect(c) = &mut connect {
        c.meta.comm = "svchost.exe".to_string();
    }
    let alerts = engine.on_event(stamped(connect, 2));
    assert!(
        alerts.is_empty(),
        "new trusted svchost must be ignored: {alerts:?}"
    );
}

// ── R2: connect + filewrite ───────────────────────────────────────────────

#[test]
fn connect_filewrite_same_pid_alerts() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(connect_event(42, 1_000_000_000));
    let alerts = engine.on_event(file_write_event(42, 2_000_000_000));
    assert!(alerts.iter().any(|a| a.technique == "T1105"));
}

#[test]
fn connect_fileread_does_not_alert_staging() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(connect_event(42, 1_000_000_000));
    let alerts = engine.on_event(file_read_event(42, 2_000_000_000));
    assert!(!alerts.iter().any(|a| a.technique == "T1105"));
}

// ── R3: spawn + connect + filewrite ──────────────────────────────────────

#[test]
fn complete_dropper_chain_alerts() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(99, 1_000_000_000));
    engine.on_event(connect_event(99, 2_000_000_000));
    let alerts = engine.on_event(file_write_event(99, 3_000_000_000));
    assert!(
        alerts.iter().any(|a| a.technique == "T1105/T1059/T1071"),
        "complete dropper chain not detected"
    );
}

/// Alerts for a process named `comm` at `image_path` that starts, then connects out.
fn alerts_for_spawn_then_connect(comm: &str, image_path: &str) -> Vec<CorrelationAlert> {
    let mut engine = CorrelationEngine::new();
    let mut exec = exec_event(99, 1_000_000_000);
    exec_set_comm_and_path(&mut exec, comm, image_path);
    engine.on_event(exec);
    let mut connect = connect_event(99, 2_000_000_000);
    if let Event::Connect(c) = &mut connect {
        c.meta.comm = comm.to_string();
    }
    engine.on_event(connect)
}

#[test]
fn windows_own_updaters_connecting_after_boot_raise_nothing() {
    for (comm, image_path) in [
        (
            "MicrosoftEdgeUpdate.exe",
            r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe",
        ),
        (
            "AppHostRegistrationVerifier.exe",
            r"C:\Windows\System32\AppHostRegistrationVerifier.exe",
        ),
        (
            "MpCmdRun.exe",
            r"C:\ProgramData\Microsoft\Windows Defender\Platform\4.18.26070.9-0\MpCmdRun.exe",
        ),
    ] {
        let alerts = alerts_for_spawn_then_connect(comm, image_path);
        assert!(alerts.is_empty(), "{comm}: {alerts:?}");
    }
}

#[test]
fn a_payload_named_like_the_edge_updater_outside_its_directory_is_still_correlated() {
    let alerts = alerts_for_spawn_then_connect(
        "MicrosoftEdgeUpdate.exe",
        r"C:\Users\Public\MicrosoftEdgeUpdate.exe",
    );
    assert!(
        alerts.iter().any(|a| a.technique == "T1059/T1071"),
        "{alerts:?}"
    );
}

#[test]
fn masqueraded_ignored_name_is_still_correlated() {
    // A payload renamed `svchost.exe` in /tmp must not inherit the IGNORED-list
    // exclusion (name-only exclusions are a trivial bypass).
    let alerts = alerts_for_spawn_then_connect("svchost.exe", "/tmp/svchost.exe");
    assert!(
        alerts.iter().any(|a| a.technique == "T1059/T1071"),
        "masqueraded svchost must still correlate: {alerts:?}"
    );
}

#[test]
fn real_system_svchost_stays_ignored() {
    let mut engine = CorrelationEngine::new();
    let mut exec = exec_event(99, 1_000_000_000);
    exec_set_comm_and_path(
        &mut exec,
        "svchost.exe",
        "C:\\Windows\\System32\\svchost.exe",
    );
    engine.on_event(exec);
    let mut connect = connect_event(99, 2_000_000_000);
    if let Event::Connect(c) = &mut connect {
        c.meta.comm = "svchost.exe".to_string();
    }
    let alerts = engine.on_event(connect);
    assert!(
        alerts.is_empty(),
        "real svchost must stay excluded: {alerts:?}"
    );
}

fn exec_set_comm_and_path(event: &mut Event, comm: &str, image_path: &str) {
    if let Event::Exec(e) = event {
        e.meta.comm = comm.to_string();
        e.image_path = image_path.to_string();
    }
}

#[test]
fn satisfied_pattern_alerts_once_per_window() {
    // Review finding: once exec+connect co-occurred, EVERY later event of the
    // pid re-emitted the identical alert — a flood from one pattern.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(99, 1_000_000_000));
    let first = engine.on_event(connect_event(99, 2_000_000_000));
    assert!(first.iter().any(|a| a.technique == "T1059/T1071"));
    let repeat = engine.on_event(connect_event(99, 3_000_000_000));
    assert!(
        repeat.iter().all(|a| a.technique != "T1059/T1071"),
        "same pattern re-alerted inside the window: {repeat:?}"
    );
    // A full window later, a fresh exec+connect pair is a new finding.
    engine.on_event(exec_event(99, 99_000_000_000));
    let later = engine.on_event(connect_event(99, 100_000_000_000));
    assert!(later.iter().any(|a| a.technique == "T1059/T1071"));
}

#[test]
fn complete_chain_masks_plain_spawn_connect() {
    // When the full chain is detected, spawn+connect alone must not
    // generate a duplicate.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(99, 1_000_000_000));
    engine.on_event(connect_event(99, 2_000_000_000));
    let alerts = engine.on_event(file_write_event(99, 3_000_000_000));
    let spawn_connect_count = alerts
        .iter()
        .filter(|a| a.technique == "T1059/T1071" && a.message.contains("spawn + network"))
        .count();
    assert_eq!(spawn_connect_count, 0, "unexpected spawn+connect duplicate");
}

// ── R4: respawn + connect ─────────────────────────────────────────────────

#[test]
fn respawn_connect_alerts() {
    let mut engine = CorrelationEngine::new();
    for i in 0..3u64 {
        engine.on_event(exec_event(77, i * 1_000_000_000));
    }
    let alerts = engine.on_event(connect_event(77, 4_000_000_000));
    assert!(
        alerts
            .iter()
            .any(|a| a.message.contains("automatic respawn"))
    );
}

/// Reproduces a real respawn (fork+exec): a new pid on each iteration, same
/// (ppid, comm) — unlike `respawn_connect_alerts` above, which artificially reuses
/// the same pid for the 3 execs. The lab's respawn-beacon scenario documented the
/// hypothesis that a per-pid rule would never trigger in this case.
#[test]
fn respawn_connect_distinct_pids_alerts() {
    let mut engine = CorrelationEngine::new();
    for (i, pid) in (101..104u32).enumerate() {
        engine.on_event(exec_with_meta(
            meta_full(pid, 999, "listener", i as u64 * 1_000_000_000),
            "",
        ));
    }
    let alerts = engine.on_event(connect_to(
        meta_full(103, 999, "listener", 4_000_000_000),
        [1, 2, 3, 4],
        4444,
    ));
    assert!(
        alerts
            .iter()
            .any(|a| a.message.contains("automatic respawn")),
        "respawn with distinct pids (real fork+exec) should alert"
    );
}

#[test]
fn two_spawns_plus_connect_no_respawn_alert() {
    // Below the threshold (3) → no respawn alert
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(77, 1_000_000_000));
    engine.on_event(exec_event(77, 2_000_000_000));
    let alerts = engine.on_event(connect_event(77, 3_000_000_000));
    assert!(
        !alerts
            .iter()
            .any(|a| a.message.contains("automatic respawn"))
    );
}

// ── R5: DNS tunnelling / exfiltration over DNS ────────────────────────────

/// 34 chars from a 32-symbol alphabet, deterministic per seed — mimics a
/// base32-encoded payload chunk (length > 30, entropy well above 3.5 bits/char).
fn encoded_label(seed: u64) -> String {
    const ALPHABET: &[u8] = b"abcdefghijklmnopqrstuvwxyz234567";
    let mut x = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).wrapping_add(1);
    (0..34)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            ALPHABET[(x % 32) as usize] as char
        })
        .collect()
}

#[test]
fn dns_tunnelling_many_encoded_subdomains_alerts() {
    let mut engine = CorrelationEngine::new();
    let mut all = Vec::new();
    for i in 0..16u64 {
        let q = format!("{}.tunnel.example.com", encoded_label(i));
        all.extend(engine.on_event(dns_query_event(4242, 1_000_000_000 + i * 100_000_000, &q)));
    }
    let dns_alerts: Vec<_> = all
        .iter()
        .filter(|a| a.technique == "T1048.003/T1071.004")
        .collect();
    assert_eq!(
        dns_alerts.len(),
        1,
        "expected exactly one DNS-tunnelling alert, got: {all:?}"
    );
    // Parent is the last two labels ("example.com"), per the documented
    // over-grouping trade-off.
    assert!(dns_alerts[0].message.contains("subdomains of example.com"));
}

/// Feeds every `queries[i]` as a DNS query from `pid`, 100 ms apart, and returns
/// every alert raised across the whole sequence.
fn run_dns_sequence(pid: u32, queries: &[String]) -> Vec<CorrelationAlert> {
    let mut engine = CorrelationEngine::new();
    let mut all = Vec::new();
    for (i, q) in queries.iter().enumerate() {
        all.extend(engine.on_event(dns_query_event(
            pid,
            1_000_000_000 + i as u64 * 100_000_000,
            q,
        )));
    }
    all
}

fn has_dns_exfil(alerts: &[CorrelationAlert]) -> bool {
    alerts.iter().any(|a| a.technique == "T1048.003/T1071.004")
}

#[test]
fn dns_normal_browsing_does_not_alert() {
    let domains = [
        "www.google.com",
        "api.github.com",
        "cdn.jsdelivr.net",
        "mail.protonmail.com",
        "static.cloudflareinsights.com",
        "fonts.gstatic.com",
        "analytics.tiktok.com",
        "settings-win.data.microsoft.com",
        "clientservices.googleapis.com",
        "s3.eu-west-1.amazonaws.com",
    ];
    let queries: Vec<String> = domains
        .iter()
        .cycle()
        .take(30)
        .map(|d| d.to_string())
        .collect();
    assert!(
        !has_dns_exfil(&run_dns_sequence(4242, &queries)),
        "normal browsing raised a DNS-tunnelling alert"
    );
}

#[test]
fn dns_few_encoded_subdomains_below_threshold_no_alert() {
    let queries: Vec<String> = (0..8u64)
        .map(|i| format!("{}.tunnel.example.com", encoded_label(i)))
        .collect();
    assert!(
        !has_dns_exfil(&run_dns_sequence(4242, &queries)),
        "8 encoded subdomains (< threshold of 10) should not alert"
    );
}

#[test]
fn dns_encoded_subdomains_scattered_across_parents_no_alert() {
    // Encoded labels, but each under its own parent domain — no single parent
    // accumulates enough to look like a channel.
    let queries: Vec<String> = (0..16u64)
        .map(|i| format!("{}.p{i}.net", encoded_label(i)))
        .collect();
    assert!(
        !has_dns_exfil(&run_dns_sequence(4242, &queries)),
        "encoded labels scattered across parents should not alert"
    );
}

#[test]
fn dns_long_but_low_entropy_subdomains_no_alert() {
    // Leftmost label > 30 chars, but near-zero entropy (one repeated char + a
    // short serial) — a padded identifier, not encoded data.
    let queries: Vec<String> = (0..20u64)
        .map(|i| format!("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa{i:04}.host.example.com"))
        .collect();
    assert!(
        !has_dns_exfil(&run_dns_sequence(4242, &queries)),
        "long low-entropy labels should not alert"
    );
}

#[test]
fn dns_repeated_identical_subdomain_no_alert() {
    // Same high-entropy label queried 20× (a retry loop) — one distinct subdomain,
    // not a channel.
    let label = encoded_label(1);
    let queries: Vec<String> = vec![format!("{label}.tunnel.example.com"); 20];
    assert!(
        !has_dns_exfil(&run_dns_sequence(4242, &queries)),
        "a single repeated subdomain should not alert"
    );
}

#[test]
fn dns_tunnelling_alerts_once_per_window() {
    let mut engine = CorrelationEngine::new();
    let mut fired = 0;
    for i in 0..16u64 {
        let q = format!("{}.tunnel.example.com", encoded_label(i));
        fired += engine
            .on_event(dns_query_event(4242, 1_000_000_000 + i * 100_000_000, &q))
            .iter()
            .filter(|a| a.technique == "T1048.003/T1071.004")
            .count();
    }
    // Every later query in the window keeps the pattern satisfied; it must not
    // re-alert (same once-per-window guard as the other rules).
    let repeat = engine.on_event(dns_query_event(
        4242,
        3_000_000_000,
        &format!("{}.tunnel.example.com", encoded_label(999)),
    ));
    assert_eq!(fired, 1, "expected exactly one alert during the burst");
    assert!(
        !has_dns_exfil(&repeat),
        "DNS-tunnelling pattern re-alerted inside the window: {repeat:?}"
    );
}

// ── R6: assembly + connect (T1055/T1620) ─────────────────────────────────

#[test]
fn assembly_load_then_connect_alerts() {
    // Execute-assembly pattern: in-memory .NET loaded, then C2 call-back.
    let mut engine = CorrelationEngine::new();
    engine.on_event(assembly_load_event(500, 1_000_000_000));
    let alerts = engine.on_event(connect_event(500, 2_000_000_000));
    assert!(
        alerts.iter().any(|a| a.technique == "T1055/T1620"),
        "assembly + connect should alert: {alerts:?}"
    );
}

#[test]
fn assembly_load_without_connect_no_alert() {
    let mut engine = CorrelationEngine::new();
    let alerts = engine.on_event(assembly_load_event(500, 1_000_000_000));
    assert!(
        !alerts.iter().any(|a| a.technique == "T1055/T1620"),
        "assembly alone should not alert: {alerts:?}"
    );
}

// ── R7: exec + smb (T1021.002) ───────────────────────────────────────────

#[test]
fn exec_then_smb_alerts() {
    // psexec-style: process spawns and immediately connects over SMB.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(600, 1_000_000_000));
    let alerts = engine.on_event(smb_connect_event(600, 2_000_000_000));
    assert!(
        alerts.iter().any(|a| a.technique == "T1021.002"),
        "exec + smb should alert: {alerts:?}"
    );
}

#[test]
fn smb_without_exec_no_lateral_movement_alert() {
    // SMB connection from a process we never saw exec — no alert from R7.
    let mut engine = CorrelationEngine::new();
    let alerts = engine.on_event(smb_connect_event(600, 1_000_000_000));
    assert!(
        !alerts.iter().any(|a| a.technique == "T1021.002"),
        "smb alone should not trigger exec+smb rule: {alerts:?}"
    );
}

// ── R8: assembly + smb (T1021.002/T1055) ─────────────────────────────────

#[test]
fn assembly_then_smb_alerts_fileless_lateral() {
    // Fileless lateral movement: in-memory implant connects over SMB — no
    // ExecEvent in sight. Hardest pattern to detect without both sensors.
    let mut engine = CorrelationEngine::new();
    engine.on_event(assembly_load_event(700, 1_000_000_000));
    let alerts = engine.on_event(smb_connect_event(700, 2_000_000_000));
    assert!(
        alerts.iter().any(|a| a.technique == "T1021.002/T1055"),
        "assembly + smb should alert: {alerts:?}"
    );
}

#[test]
fn assembly_smb_masks_exec_smb_subset() {
    // When the full fileless chain fires, exec+smb must not also fire
    // (superset-first ordering in evaluate(), mirroring complete_chain_masks_plain).
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(700, 1_000_000_000));
    engine.on_event(assembly_load_event(700, 2_000_000_000));
    let alerts = engine.on_event(smb_connect_event(700, 3_000_000_000));
    let exec_smb_count = alerts
        .iter()
        .filter(|a| a.technique == "T1021.002" && !a.technique.contains("/T1055"))
        .count();
    assert_eq!(
        exec_smb_count, 0,
        "exec+smb must not fire when assembly+smb already fired: {alerts:?}"
    );
    assert!(
        alerts.iter().any(|a| a.technique == "T1021.002/T1055"),
        "assembly+smb alert missing: {alerts:?}"
    );
}

#[test]
fn eviction_outside_window() {
    let window = Duration::from_secs(10);
    let mut engine = CorrelationEngine::with_window(window);

    // Exec at t=0s
    engine.on_event(exec_event(1234, 0));

    // Connect at t=11s — outside the window, the exec must have been evicted
    let alerts = engine.on_event(connect_event(1234, 11_000_000_000));
    assert!(
        alerts.is_empty(),
        "an exec outside the window must no longer correlate"
    );
}

// ── sshd's address-selection probe is not a network connection (#538) ──────────

fn probe_connect(pid: u32, ppid: u32, comm: &str, ts_ns: u64) -> Event {
    connect_to(meta_full(pid, ppid, comm, ts_ns), [0, 0, 0, 0], 65535)
}

fn relay_connect(pid: u32, ppid: u32, comm: &str, ts_ns: u64) -> Event {
    connect_to(meta_full(pid, ppid, comm, ts_ns), [0, 0, 0, 0], 4444)
}

#[test]
fn spawn_then_the_sshd_probe_does_not_alert() {
    // `sshd-auth` execs, then `connect()`s to 0.0.0.0:65535 on every login.
    let mut engine = CorrelationEngine::new();
    assert!(
        engine
            .on_event(exec_with_meta(
                meta_full(4259, 1, "sshd-auth", 1_000_000_000),
                ""
            ))
            .is_empty()
    );
    let alerts = engine.on_event(probe_connect(4259, 1, "sshd-auth", 2_000_000_000));
    assert!(alerts.is_empty(), "{alerts:?}");
}

#[test]
fn spawn_then_a_connect_to_the_unspecified_address_on_another_port_still_alerts() {
    // Only the probe is skipped: `0.0.0.0:4444` reaches the local host like loopback.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_with_meta(
        meta_full(4260, 1, "implant", 1_000_000_000),
        "",
    ));
    let alerts = engine.on_event(relay_connect(4260, 1, "implant", 2_000_000_000));
    assert!(
        alerts.iter().any(|a| a.technique == "T1059/T1071"),
        "{alerts:?}"
    );
}

#[test]
fn the_sshd_probe_plus_a_payload_write_does_not_alert() {
    // The staging (R2) and full dropper chain (R3) rules take the same network leg.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(4261, 1_000_000_000));
    engine.on_event(probe_connect(4261, 0, "", 2_000_000_000));
    let alerts = engine.on_event(file_write_event(4261, 3_000_000_000));
    assert!(alerts.is_empty(), "{alerts:?}");
}

#[test]
fn repeated_sshd_logins_do_not_raise_a_respawn_alert() {
    // 27 logins produced 54 sshd-auth/sshd-session execs and one "automatic respawn
    // with suspected beaconing" alert on the lab VM.
    let mut engine = CorrelationEngine::new();
    let mut alerts = Vec::new();
    for (i, pid) in (300..306u32).enumerate() {
        let ts = i as u64 * 1_000_000_000;
        alerts.extend(engine.on_event(exec_with_meta(meta_full(pid, 900, "sshd-session", ts), "")));
        alerts.extend(engine.on_event(probe_connect(pid, 900, "sshd-session", ts + 1_000)));
    }
    assert!(alerts.is_empty(), "{alerts:?}");
}

#[test]
fn a_respawning_process_beaconing_to_the_unspecified_address_still_alerts() {
    let mut engine = CorrelationEngine::new();
    let mut alerts = Vec::new();
    for (i, pid) in (310..316u32).enumerate() {
        let ts = i as u64 * 1_000_000_000;
        alerts.extend(engine.on_event(exec_with_meta(meta_full(pid, 901, "listener", ts), "")));
        alerts.extend(engine.on_event(relay_connect(pid, 901, "listener", ts + 1_000)));
    }
    assert!(
        alerts
            .iter()
            .any(|a| a.message.contains("automatic respawn")),
        "{alerts:?}"
    );
}

#[test]
fn an_assembly_load_plus_the_sshd_probe_does_not_alert() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(assembly_load_event(4262, 1_000_000_000));
    let alerts = engine.on_event(probe_connect(4262, 0, "", 2_000_000_000));
    assert!(alerts.is_empty(), "{alerts:?}");
}
