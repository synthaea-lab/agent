//! Co-occurrence rule tests, including the once-per-window and masquerade
//! regression tests.
//!
//! The bare spawn+connect and respawn+connect co-occurrences are demoted to belief
//! evidence only (roadmap §3): they surface no alert, so the tests that once asserted a
//! `T1059/T1071` finding now assert the demotion (no finding, belief still rises) and the
//! network-leg, masquerade, recycled-pid and dedup behaviours are exercised through the
//! surviving dropper-chain rules, which add a payload file write.

use super::*;
use crate::{CorrelationAlert, bayes::PRIOR_LOG_ODDS};

/// Drives `comm`@`image_path` through exec + connect + payload write under one pid, the
/// full-chain (`spawn_connect_filewrite`) observable that replaced the bare spawn+connect.
/// Every event carries `comm`, as a real process's own events would, so the ignore/
/// masquerade gate sees a consistent entity.
fn dropper_chain_alerts(comm: &str, image_path: &str) -> Vec<CorrelationAlert> {
    let mut engine = CorrelationEngine::new();
    let mut exec = exec_event(99, 1_000_000_000);
    exec_set_comm_and_path(&mut exec, comm, image_path);
    engine.on_event(exec);
    let mut connect = connect_event(99, 2_000_000_000);
    if let Event::Connect(c) = &mut connect {
        c.meta.comm = comm.to_string();
    }
    engine.on_event(connect);
    let mut write = file_write_event(99, 3_000_000_000);
    if let Event::FileOpen(f) = &mut write {
        f.meta.comm = comm.to_string();
    }
    engine.on_event(write)
}

#[test]
fn bare_spawn_then_connect_surfaces_no_alert_but_feeds_the_belief() {
    // Roadmap §3: a spawn followed by a connect is belief evidence only now.
    let mut engine = CorrelationEngine::new();
    let alerts = engine.on_event(exec_event(1234, 1_000_000_000));
    assert!(alerts.is_empty());

    let alerts = engine.on_event(connect_event(1234, 2_000_000_000));
    assert!(
        alerts.is_empty(),
        "bare spawn+connect must not surface a finding: {alerts:?}"
    );
    let belief = engine.belief_for_pid(1234).expect("belief expected");
    assert!(
        belief.log_odds > PRIOR_LOG_ODDS,
        "the spawn+connect signal must still raise the belief above the prior, got {}",
        belief.log_odds
    );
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
    // Exercised through the full dropper chain: the first incarnation's exec must not join
    // the second's connect+write, and its `fired` record must not suppress the second
    // incarnation's own chain.
    let mut engine = CorrelationEngine::new();
    engine.on_event(stamped(exec_event(1234, 1_000_000_000), 1));
    engine.on_event(stamped(connect_event(1234, 2_000_000_000), 1));
    let old_alerts = engine.on_event(stamped_write(1234, 2_500_000_000, 1));
    assert!(
        old_alerts
            .iter()
            .any(|a| a.technique == "T1105/T1059/T1071"),
        "the first incarnation's full chain must fire: {old_alerts:?}"
    );

    // Second incarnation: connect + write, but no gen-2 exec yet, so the full chain
    // (which needs an exec) must not fire from the old exec.
    engine.on_event(stamped(connect_event(1234, 3_000_000_000), 2));
    let early_alerts = engine.on_event(stamped_write(1234, 3_500_000_000, 2));
    assert!(
        !early_alerts
            .iter()
            .any(|a| a.technique == "T1105/T1059/T1071"),
        "old exec must not join the new incarnation's connect+write: {early_alerts:?}"
    );
    let vector = engine.behavior_vector_for_pid(1234, Some(2)).unwrap();
    assert_eq!(vector.has_exec, 0.0);

    let new_alerts = engine.on_event(stamped(exec_event(1234, 4_000_000_000), 2));
    assert!(
        new_alerts
            .iter()
            .any(|a| a.technique == "T1105/T1059/T1071"),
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
    engine.on_event(stamped(connect, 2));
    let mut write = file_write_event(4000, 4_000_000_000);
    if let Event::FileOpen(f) = &mut write {
        f.meta.comm = "svchost.exe".to_string();
        f.meta.process_generation = Some(2);
    }
    let alerts = engine.on_event(write);
    assert!(
        alerts.is_empty(),
        "new trusted svchost must be ignored, even writing a payload: {alerts:?}"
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

#[test]
fn windows_own_updaters_running_the_dropper_shape_raise_nothing() {
    // A trusted updater that execs, connects and writes to its own area is still excluded:
    // the name/masquerade gate keeps the combination rules off it (the bare spawn+connect
    // it used to trip is gone outright, roadmap §3).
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
        let alerts = dropper_chain_alerts(comm, image_path);
        assert!(alerts.is_empty(), "{comm}: {alerts:?}");
    }
}

#[test]
fn a_payload_named_like_the_edge_updater_outside_its_directory_is_still_correlated() {
    let alerts = dropper_chain_alerts(
        "MicrosoftEdgeUpdate.exe",
        r"C:\Users\Public\MicrosoftEdgeUpdate.exe",
    );
    assert!(
        alerts.iter().any(|a| a.technique == "T1105/T1059/T1071"),
        "{alerts:?}"
    );
}

#[test]
fn masqueraded_ignored_name_is_still_correlated() {
    // A payload renamed `svchost.exe` in /tmp must not inherit the IGNORED-list
    // exclusion (name-only exclusions are a trivial bypass).
    let alerts = dropper_chain_alerts("svchost.exe", "/tmp/svchost.exe");
    assert!(
        alerts.iter().any(|a| a.technique == "T1105/T1059/T1071"),
        "masqueraded svchost must still correlate: {alerts:?}"
    );
}

#[test]
fn real_system_svchost_stays_ignored() {
    let alerts = dropper_chain_alerts("svchost.exe", "C:\\Windows\\System32\\svchost.exe");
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

/// Whether the dropper-chain (`T1105/T1059/T1071`) or staging (`T1105`) finding is present.
fn has_dropper_finding(alerts: &[CorrelationAlert]) -> bool {
    alerts
        .iter()
        .any(|a| a.technique == "T1105/T1059/T1071" || a.technique == "T1105")
}

#[test]
fn a_package_manager_doing_the_dropper_shape_raises_no_dropper_chain_finding() {
    // A package install is download+spawn+write by nature (winget crossed BAYES on a stock
    // Windows 11, apt's back ends trip the chain on Debian). The finding gate keeps the
    // dropper-chain and staging rules off a package manager at a trusted path
    // (`docs/correlation.md`), on the same image provenance as the kill shield.
    for (comm, image) in [
        ("apt-get", "/usr/bin/apt-get"),
        ("dpkg", "/usr/bin/dpkg"),
        ("https", "/usr/lib/apt/methods/https"),
        ("pip3", "/usr/bin/pip3"),
        ("npm", "/usr/bin/npm"),
        (
            "winget.exe",
            r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.22.0_x64__8wekyb3d8bbwe\winget.exe",
        ),
        ("msiexec.exe", r"C:\Windows\System32\msiexec.exe"),
    ] {
        let alerts = dropper_chain_alerts(comm, image);
        assert!(
            !has_dropper_finding(&alerts),
            "{comm} @ {image} must raise no dropper-chain finding: {alerts:?}"
        );
    }
}

#[test]
fn node_running_npm_doing_the_dropper_shape_raises_no_dropper_chain_finding() {
    // npm runs as `/usr/bin/node /usr/bin/npm install …` (debian12, 2026-12-01): the gate
    // reads the first-party script from the exec-time argv, so the install's download + tree
    // writes + helper spawns do not surface a dropper-chain finding.
    let mut engine = CorrelationEngine::new();
    let mut exec = exec_event(99, 1_000_000_000);
    exec_set_comm_and_path(&mut exec, "npm", "/usr/bin/node");
    if let Event::Exec(e) = &mut exec {
        e.argv = ["node", "/usr/bin/npm", "install", "isarray"]
            .iter()
            .map(|p| (*p).to_owned())
            .collect();
    }
    engine.on_event(exec);
    let mut connect = connect_event(99, 2_000_000_000);
    if let Event::Connect(c) = &mut connect {
        c.meta.comm = "npm".to_string();
    }
    engine.on_event(connect);
    let mut write = file_write_event(99, 3_000_000_000);
    if let Event::FileOpen(f) = &mut write {
        f.meta.comm = "npm".to_string();
    }
    let alerts = engine.on_event(write);
    assert!(
        !has_dropper_finding(&alerts),
        "node running npm must raise no dropper-chain finding: {alerts:?}"
    );
}

#[test]
fn a_real_dropper_or_a_renamed_package_manager_still_raises_the_full_chain() {
    // The gate is image provenance, not name: a shell or interpreter, and a package-manager
    // name copied into a writable location, still fire — a real dropper is unaffected.
    for (comm, image) in [
        ("sh", "/bin/sh"),
        ("curl", "/usr/bin/curl"),
        ("apt-get", "/tmp/apt-get"),
        ("pip3", "/home/bob/.local/bin/pip3"),
    ] {
        let alerts = dropper_chain_alerts(comm, image);
        assert!(
            alerts.iter().any(|a| a.technique == "T1105/T1059/T1071"),
            "{comm} @ {image} full chain: {alerts:?}"
        );
        assert!(
            alerts.iter().any(|a| a.technique == "T1105"),
            "{comm} @ {image} staging: {alerts:?}"
        );
    }
}

#[test]
fn satisfied_pattern_alerts_once_per_window() {
    // Review finding: once the chain co-occurred, EVERY later event of the pid
    // re-emitted the identical alert — a flood from one pattern.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(99, 1_000_000_000));
    engine.on_event(connect_event(99, 2_000_000_000));
    let first = engine.on_event(file_write_event(99, 3_000_000_000));
    assert!(first.iter().any(|a| a.technique == "T1105/T1059/T1071"));
    let repeat = engine.on_event(file_write_event(99, 4_000_000_000));
    assert!(
        repeat.iter().all(|a| a.technique != "T1105/T1059/T1071"),
        "same pattern re-alerted inside the window: {repeat:?}"
    );
    // A full window later, a fresh exec+connect+write is a new finding.
    engine.on_event(exec_event(99, 99_000_000_000));
    engine.on_event(connect_event(99, 100_000_000_000));
    let later = engine.on_event(file_write_event(99, 101_000_000_000));
    assert!(later.iter().any(|a| a.technique == "T1105/T1059/T1071"));
}

#[test]
fn a_real_beacon_shape_surfaces_no_bare_spawn_connect_finding() {
    // Roadmap §3: exec + repeated connects (the beacon shape, no payload write) must
    // surface no co-occurrence finding at all — it is belief evidence only now.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(99, 1_000_000_000));
    let mut all = Vec::new();
    for i in 0..6u64 {
        all.extend(engine.on_event(connect_event(99, (2 + i) * 1_000_000_000)));
    }
    assert!(
        all.iter().all(|a| a.technique != "T1059/T1071"),
        "no bare spawn+connect finding may surface: {all:?}"
    );
}

// ── respawn + connect: demoted to belief evidence (roadmap §3) ─────────────

#[test]
fn respawn_then_connect_surfaces_no_alert_but_feeds_the_belief() {
    // Three execs of one (ppid, comm) plus a connect: no finding surfaces, but the
    // entity's belief still rises above the prior from the connect signal.
    let mut engine = CorrelationEngine::new();
    let mut all = Vec::new();
    for (i, pid) in (101..104u32).enumerate() {
        all.extend(engine.on_event(exec_with_meta(
            meta_full(pid, 999, "listener", i as u64 * 1_000_000_000),
            "",
        )));
    }
    all.extend(engine.on_event(connect_to(
        meta_full(103, 999, "listener", 4_000_000_000),
        [1, 2, 3, 4],
        4444,
    )));
    assert!(
        all.iter().all(|a| a.technique != "T1059/T1071"),
        "respawn+connect must surface no finding: {all:?}"
    );
    let belief = engine
        .belief_for_pid(103)
        .expect("the (ppid, comm) entity has a belief");
    assert!(
        belief.log_odds > PRIOR_LOG_ODDS,
        "the connect signal must still raise the respawning entity's belief, got {}",
        belief.log_odds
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
fn a_connect_to_the_unspecified_address_on_another_port_still_completes_the_chain() {
    // Only the probe (`:65535`) is skipped: `0.0.0.0:4444` reaches the local host like
    // loopback, so exec + that connect + a payload write is still the full dropper chain.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_with_meta(
        meta_full(4260, 1, "implant", 1_000_000_000),
        "",
    ));
    engine.on_event(relay_connect(4260, 1, "implant", 2_000_000_000));
    let alerts = engine.on_event(file_write_event(4260, 3_000_000_000));
    assert!(
        alerts.iter().any(|a| a.technique == "T1105/T1059/T1071"),
        "{alerts:?}"
    );
}

#[test]
fn the_sshd_probe_plus_a_payload_write_does_not_alert() {
    // The staging and full dropper chain rules take the same network leg, which must
    // still skip the probe.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(4261, 1_000_000_000));
    engine.on_event(probe_connect(4261, 0, "", 2_000_000_000));
    let alerts = engine.on_event(file_write_event(4261, 3_000_000_000));
    assert!(alerts.is_empty(), "{alerts:?}");
}

#[test]
fn an_assembly_load_plus_the_sshd_probe_does_not_alert() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(assembly_load_event(4262, 1_000_000_000));
    let alerts = engine.on_event(probe_connect(4262, 0, "", 2_000_000_000));
    assert!(alerts.is_empty(), "{alerts:?}");
}

// ── A browser's own scratch files are not a payload ─────────────────────────────────────
//
// Headless Chromium on Rocky 9.7 (2026-12-04): every start opens a few
// `/tmp/.org.chromium.Chromium.XXXXXX` files, and a start that also resolves a name (a DNS
// datagram, plus the port-0 connects of glibc's address selection) satisfied both the staging
// and the dropper-chain rules, 4 runs in 15. Only that name, only for the captured image.

const BROWSER_IMAGE: &str = "/usr/lib64/chromium-browser/chromium-browser";
const BROWSER_LAUNCHER: &str = "/usr/bin/chromium-browser";
const SCRATCH: &str = "/tmp/.org.chromium.Chromium.txt6uD";
// The URL fetcher's staged file, from the same capture family (Rocky 9.7, 2026-12-07): the
// run that failed after the fix above wrote this, after its DNS datagram.
const FETCHER_FILE: &str = "/tmp/org.chromium.Chromium.chromium_chrome_url_fetcher_.OOgjf1/\
     8fb065ab808a77986239e3fd1fe01b7d86ffc5bc225b37b494a8a386f97f99de";

fn write_to(pid: u32, ts_ns: u64, path: &str) -> Event {
    // O_RDWR | O_CREAT | O_EXCL, the flags mkstemp opens with (194 in the capture).
    Event::FileOpen(FileOpenEvent {
        meta: meta(pid, ts_ns),
        path: path.to_string(),
        flags: 0o2 | 0o100 | 0o200,
    })
}

/// Drives a process through: exec of each image in `execs` (the launcher, then the browser),
/// a DNS datagram, and one write per path in `writes`. Returns every alert raised.
fn browser_alerts(execs: &[&str], writes: &[&str]) -> Vec<CorrelationAlert> {
    let mut engine = CorrelationEngine::new();
    let mut alerts = Vec::new();
    let mut ts = 1_000_000_000;
    for image in execs {
        alerts.extend(engine.on_event(exec_with_meta(meta(77, ts), image)));
        ts += 1_000_000;
    }
    alerts.extend(engine.on_event(udp_send_to(77, ts, 53)));
    for path in writes {
        ts += 1_000_000;
        alerts.extend(engine.on_event(write_to(77, ts, path)));
    }
    alerts
}

#[test]
fn a_browser_resolving_a_name_and_opening_its_scratch_files_raises_no_dropper_finding() {
    // The launcher script execs the browser in place (same pid): the second exec is the image
    // that writes the scratch files.
    let alerts = browser_alerts(
        &[BROWSER_LAUNCHER, BROWSER_IMAGE],
        &[
            SCRATCH,
            "/tmp/.org.chromium.Chromium.JDwRkn",
            "/tmp/.org.chromium.Chromium.dqquDH",
        ],
    );
    assert!(
        !has_dropper_finding(&alerts),
        "the browser's own scratch files must not read as a payload: {alerts:?}"
    );
}

#[test]
fn a_browser_staging_a_download_in_its_url_fetcher_directory_raises_no_dropper_finding() {
    // The staged file sits in a `chromium_chrome_url_fetcher_` directory under /tmp, named by a
    // sha256 digest: not the `mkstemp` name, and the run that wrote it failed the scenario.
    let alerts = browser_alerts(
        &[BROWSER_LAUNCHER, BROWSER_IMAGE],
        &[SCRATCH, FETCHER_FILE, "/tmp/.org.chromium.Chromium.JDwRkn"],
    );
    assert!(
        !has_dropper_finding(&alerts),
        "the URL fetcher's staged file must not read as a payload: {alerts:?}"
    );
}

#[test]
fn the_url_fetchers_file_written_by_another_image_still_raises_both_findings() {
    for image in ["/usr/bin/curl", "/tmp/chromium-browser", BROWSER_LAUNCHER] {
        let alerts = browser_alerts(&[image], &[FETCHER_FILE]);
        assert!(
            alerts.iter().any(|a| a.technique == "T1105/T1059/T1071"),
            "{image}: full chain: {alerts:?}"
        );
        assert!(
            alerts.iter().any(|a| a.technique == "T1105"),
            "{image}: staging: {alerts:?}"
        );
    }
}

#[test]
fn a_browser_pid_writing_near_misses_of_the_url_fetchers_file_still_raises_both_findings() {
    for payload in [
        // A script in the fetcher's directory, a name that is not a digest, a deeper path.
        "/tmp/org.chromium.Chromium.chromium_chrome_url_fetcher_.OOgjf1/payload.sh",
        "/tmp/org.chromium.Chromium.chromium_chrome_url_fetcher_.OOgjf1/8fb065ab808a7798",
        "/tmp/org.chromium.Chromium.chromium_chrome_url_fetcher_.OOgjf1/x/\
         8fb065ab808a77986239e3fd1fe01b7d86ffc5bc225b37b494a8a386f97f99de",
        // The same directory name in another temporary location.
        "/var/tmp/org.chromium.Chromium.chromium_chrome_url_fetcher_.OOgjf1/\
         8fb065ab808a77986239e3fd1fe01b7d86ffc5bc225b37b494a8a386f97f99de",
    ] {
        let alerts = browser_alerts(&[BROWSER_LAUNCHER, BROWSER_IMAGE], &[FETCHER_FILE, payload]);
        assert!(
            alerts.iter().any(|a| a.technique == "T1105/T1059/T1071"),
            "{payload}: full chain: {alerts:?}"
        );
        assert!(
            alerts.iter().any(|a| a.technique == "T1105"),
            "{payload}: staging: {alerts:?}"
        );
    }
}

#[test]
fn the_same_scratch_name_written_by_another_image_still_raises_both_findings() {
    // The name proves nothing: only the image does.
    for image in ["/usr/bin/curl", "/tmp/chromium-browser", BROWSER_LAUNCHER] {
        let alerts = browser_alerts(&[image], &[SCRATCH]);
        assert!(
            alerts.iter().any(|a| a.technique == "T1105/T1059/T1071"),
            "{image}: full chain: {alerts:?}"
        );
        assert!(
            alerts.iter().any(|a| a.technique == "T1105"),
            "{image}: staging: {alerts:?}"
        );
    }
}

#[test]
fn a_browser_pid_writing_anything_else_in_tmp_still_raises_both_findings() {
    // The exemption is the file name, not the pid: a payload dropped by the browser process
    // (a compromised renderer's helper, an extension) is still seen.
    for payload in [
        "/tmp/payload",
        "/tmp/update.sh",
        "/tmp/.org.chromium.Chromium.x.sh",
        "/tmp/.org.chromium.Chromium.toolong1",
        "/var/tmp/.org.chromium.Chromium.txt6uD",
        "/dev/shm/.org.chromium.Chromium.txt6uD",
    ] {
        let alerts = browser_alerts(&[BROWSER_LAUNCHER, BROWSER_IMAGE], &[SCRATCH, payload]);
        assert!(
            alerts.iter().any(|a| a.technique == "T1105/T1059/T1071"),
            "{payload}: full chain: {alerts:?}"
        );
        assert!(
            alerts.iter().any(|a| a.technique == "T1105"),
            "{payload}: staging: {alerts:?}"
        );
    }
}

#[test]
fn a_browser_that_execs_into_another_image_loses_the_exemption() {
    // Re-exec clearing, as for the package manager: a shell the browser process execs into is
    // a different image, and the scratch name it then writes counts again.
    let alerts = browser_alerts(&[BROWSER_IMAGE, "/bin/sh"], &[SCRATCH]);
    assert!(
        alerts.iter().any(|a| a.technique == "T1105/T1059/T1071"),
        "{alerts:?}"
    );
}

#[test]
fn a_copy_of_the_browser_outside_its_install_path_is_not_trusted() {
    for image in [
        "/tmp/usr/lib64/chromium-browser/chromium-browser",
        "/home/alice/chromium-browser",
        "/usr/lib64/chromium-browser/chromium-browser.bak",
    ] {
        let alerts = browser_alerts(&[image], &[SCRATCH]);
        assert!(has_dropper_finding(&alerts), "{image}: {alerts:?}");
    }
}
