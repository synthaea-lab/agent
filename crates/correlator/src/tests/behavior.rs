//! `BehaviorVector` feature extraction and the naive-Bayes belief tests.

use super::*;
use crate::{KillShield, MlUpdateError};

// ── BehaviorVector ─────────────────────────────────────────────────────────

#[test]
fn bv_unknown_pid_returns_none() {
    let engine = CorrelationEngine::new();
    assert!(engine.behavior_vector_for_pid(9999, None).is_none());
}

#[test]
fn bv_exec_only() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(11, 1_000_000_000));
    let bv = engine.behavior_vector_for_pid(11, None).unwrap();
    assert_eq!(bv.has_exec, 1.0);
    assert_eq!(bv.has_connect, 0.0);
    assert_eq!(bv.has_filewrite, 0.0);
    assert_eq!(bv.connect_count, 0.0);
    assert_eq!(bv.dest_is_external, 0.0);
}

#[test]
fn recycled_pid_does_not_update_the_old_entity_belief() {
    let mut engine = CorrelationEngine::new();
    let old_exec = stamped(
        exec_with_meta(meta_full(5000, 77, "old", 1_000_000_000), ""),
        1,
    );
    engine.on_event(old_exec);
    let old_odds = engine.belief_for_entity(77, "old").unwrap().log_odds;

    let new_connect = stamped(
        connect_to(meta_full(5000, 0, "new", 2_000_000_000), [8, 8, 8, 8], 80),
        2,
    );
    engine.on_event(new_connect);

    assert_eq!(
        engine.belief_for_entity(77, "old").unwrap().log_odds,
        old_odds
    );
    assert!(engine.belief_for_entity(5000, "new").is_some());
}

#[test]
fn bv_exec_connect_delta_correct() {
    let mut engine = CorrelationEngine::new();
    // Exec at t=0, Connect at t=500ms
    engine.on_event(exec_event(22, 0));
    engine.on_event(connect_event(22, 500_000_000));
    let bv = engine.behavior_vector_for_pid(22, None).unwrap();
    assert_eq!(bv.has_exec, 1.0);
    assert_eq!(bv.has_connect, 1.0);
    assert!(
        (bv.time_exec_to_connect_ms - 500.0).abs() < 1.0,
        "expected delta 500 ms, got {}",
        bv.time_exec_to_connect_ms
    );
    assert_eq!(bv.connect_count, 1.0);
}

#[test]
fn bv_external_ip_detected() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(connect_to(meta(33, 1_000_000_000), [8, 8, 8, 8], 53));
    let bv = engine.behavior_vector_for_pid(33, None).unwrap();
    assert_eq!(bv.dest_is_external, 1.0);
}

#[test]
fn bv_private_ip_not_external() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(connect_to(meta(44, 1_000_000_000), [192, 168, 1, 1], 80));
    let bv = engine.behavior_vector_for_pid(44, None).unwrap();
    assert_eq!(bv.dest_is_external, 0.0);
}

#[test]
fn bv_unspecified_ip_not_external() {
    // Regression 2026-08-31: `0.0.0.0` (unspecified address) observed on a
    // `connect()` from `sshd` in a real session — must not be classified as external.
    let mut engine = CorrelationEngine::new();
    engine.on_event(connect_to(meta(55, 1_000_000_000), [0, 0, 0, 0], 22));
    let bv = engine.behavior_vector_for_pid(55, None).unwrap();
    assert_eq!(bv.dest_is_external, 0.0);
}

fn connect_to_v6(meta: EventMeta, daddr: std::net::Ipv6Addr, dport: u16) -> Event {
    Event::Connect(ConnectEvent {
        meta,
        daddr: std::net::IpAddr::V6(daddr),
        dport,
    })
}

fn dest_is_external_v6(pid: u32, daddr: &str) -> f32 {
    let mut engine = CorrelationEngine::new();
    let addr: std::net::Ipv6Addr = daddr.parse().unwrap();
    engine.on_event(connect_to_v6(meta(pid, 1_000_000_000), addr, 443));
    engine
        .behavior_vector_for_pid(pid, None)
        .unwrap()
        .dest_is_external
}

#[test]
fn bv_global_ipv6_is_external() {
    // Parity with the ml mirror (agent#203): a public IPv6 C2 must score 1.0,
    // not be skipped. Rust is the reference for this case.
    assert_eq!(dest_is_external_v6(56, "2606:4700:4700::1111"), 1.0);
    assert_eq!(dest_is_external_v6(57, "2001:4860:4860::8888"), 1.0);
}

#[test]
fn bv_non_global_ipv6_is_not_external() {
    for (pid, addr) in [
        (58, "::1"),
        (59, "::"),
        (60, "fe80::1"),
        (61, "fc00::1"),
        (62, "fd12:3456:789a::1"),
        (63, "ff02::1"),
    ] {
        assert_eq!(dest_is_external_v6(pid, addr), 0.0, "{addr}");
    }
}

#[test]
fn bv_ipv4_mapped_ipv6_is_classified_as_its_ipv4_address() {
    // A dual-stack `AF_INET6` socket connecting to an IPv4 peer records `::ffff:a.b.c.d`.
    // Loopback, RFC 1918 and unspecified peers stay internal; a public one stays external.
    for (pid, addr) in [
        (70, "::ffff:127.0.0.1"),
        (71, "::ffff:10.0.0.1"),
        (72, "::ffff:192.168.1.1"),
        (73, "::ffff:0.0.0.0"),
    ] {
        assert_eq!(dest_is_external_v6(pid, addr), 0.0, "{addr}");
    }
    assert_eq!(dest_is_external_v6(74, "::ffff:8.8.8.8"), 1.0);
}

#[test]
fn bv_unspecified_is_internal_for_v4_and_v6_alike() {
    // agent#203 case 2: `0.0.0.0` is not external, same as `::`. The ml mirror
    // counted it as external; Rust is the reference.
    let mut engine = CorrelationEngine::new();
    engine.on_event(connect_to(meta(64, 1_000_000_000), [0, 0, 0, 0], 22));
    let v4 = engine.behavior_vector_for_pid(64, None).unwrap();
    assert_eq!(v4.dest_is_external, 0.0);
    assert_eq!(dest_is_external_v6(65, "::"), 0.0);
}

fn is_suspicious_path_of(image_path: &str) -> f32 {
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_with_meta(meta(66, 1_000_000_000), image_path));
    engine
        .behavior_vector_for_pid(66, None)
        .unwrap()
        .is_suspicious_path
}

#[test]
fn bv_suspicious_path_is_case_insensitive_for_ascii() {
    assert_eq!(
        is_suspicious_path_of("C:\\Users\\x\\APPDATA\\Roaming\\a.exe"),
        1.0
    );
    assert_eq!(is_suspicious_path_of("C:\\Users\\x\\DoWnLoAdS\\a.exe"), 1.0);
    assert_eq!(is_suspicious_path_of("C:\\Windows\\System32\\a.exe"), 0.0);
}

#[test]
fn bv_suspicious_path_reads_whole_folder_names_not_parts_of_one() {
    // benign-winget, Windows 11 lab 2026-12-23: `desktop` inside the App Installer's package
    // folder name put winget at BAYES 98% on its own downloads.
    for trusted in [
        r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.30.319.0_x64__8wekyb3d8bbwe\winget.exe",
        r"C:\Program Files\DownloadsManager\dm.exe",
        r"C:\Program Files\AppDataTool\tool.exe",
    ] {
        assert_eq!(is_suspicious_path_of(trusted), 0.0, "{trusted}");
    }
    for dropped in [
        r"C:\Users\x\Desktop\invoice.exe",
        r"C:\Users\x\Downloads\setup.exe",
        r"C:\Users\x\AppData\Local\a.exe",
    ] {
        assert_eq!(is_suspicious_path_of(dropped), 1.0, "{dropped}");
    }
}

#[test]
fn bv_suspicious_path_lowercasing_is_ascii_only() {
    // agent#203 case 3: Rust is the reference (ASCII-only lowercasing); the ml
    // mirror must align (https://github.com/synthaea-lab/ml/issues/51).
    // U+212A KELVIN SIGN lowercases to ASCII `k` under Unicode lowering, so
    // `DES<U+212A>TOP` would match `desktop` there; it must not match here.
    assert_eq!(
        is_suspicious_path_of("C:\\Users\\x\\DES\u{212A}TOP\\a.exe"),
        0.0
    );
    assert_eq!(is_suspicious_path_of("C:\\Users\\x\\DESKTOP\\a.exe"), 1.0);
}

#[test]
fn bv_distinct_dports() {
    let mut engine = CorrelationEngine::new();
    // Two connections to different ports
    engine.on_event(connect_event(66, 1_000_000_000)); // port 4444
    engine.on_event(connect_to(meta(66, 2_000_000_000), [1, 2, 3, 4], 80));
    let bv = engine.behavior_vector_for_pid(66, None).unwrap();
    assert_eq!(bv.connect_count, 2.0);
    assert_eq!(bv.distinct_dports, 2.0);
}

#[test]
fn bv_filewrite_present() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(file_write_event(77, 1_000_000_000));
    let bv = engine.behavior_vector_for_pid(77, None).unwrap();
    assert_eq!(bv.has_filewrite, 1.0);
    assert_eq!(bv.has_exec, 0.0);
}

#[test]
fn bv_to_vec_has_9_features() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event(88, 1_000_000_000));
    let bv = engine.behavior_vector_for_pid(88, None).unwrap();
    assert_eq!(bv.to_vec().len(), 9);
}

// ── Naive Bayes filter ─────────────────────────────────────────────────────

fn exec_event_with_ppid(pid: u32, ppid: u32, ts_ns: u64) -> Event {
    exec_with_meta(meta_full(pid, ppid, "", ts_ns), "")
}

fn exec_event_suspicious(pid: u32, ppid: u32, ts_ns: u64) -> Event {
    // Path in AppData → is_suspicious_path = 1.0
    exec_with_meta(
        meta_full(pid, ppid, "", ts_ns),
        "C:\\Users\\solka\\AppData\\Roaming\\malware.exe",
    )
}

fn connect_event_external(pid: u32, ts_ns: u64) -> Event {
    // Public IP → dest_is_external = 1.0
    connect_to(meta(pid, ts_ns), [185, 220, 101, 1], 4444)
}

#[test]
fn bayes_prior_at_1_percent() {
    let engine = CorrelationEngine::new();
    // No events → no belief
    assert!(engine.belief_for_pid(9999).is_none());
}

#[test]
fn bayes_rises_on_suspicious_path_and_external_ip() {
    let mut engine = CorrelationEngine::new();
    // ExecEvent from AppData
    engine.on_event(exec_event_suspicious(100, 50, 1_000_000_000));
    // ConnectEvent to a public IP
    engine.on_event(connect_event_external(100, 1_100_000_000));

    let belief = engine.belief_for_pid(100).expect("belief expected");
    // Suspicious path (+3.60) + external IP (+1.23) + connect (+1.19) + time (<2s,
    // +1.90) → log_odds >> prior. Must cross BAYES_THRESHOLD (2.0) on the very
    // first connection.
    assert!(
        belief.log_odds > PRIOR_LOG_ODDS,
        "log_odds must have risen above the prior, got {}",
        belief.log_odds
    );
    assert!(
        belief.probability() > 0.01,
        "probability must be > 1%, got {}",
        belief.probability()
    );
}

#[test]
fn bayes_alerts_on_threshold_crossing() {
    let mut engine = CorrelationEngine::new();
    // Suspicious path + external IP + many connections → must cross BAYES_THRESHOLD
    engine.on_event(exec_event_suspicious(200, 50, 0));
    // 20 ConnectEvents to an external IP → connect_count grows into the strong band
    for i in 0..20u64 {
        let alerts = engine.on_event(connect_event_external(200, (i + 1) * 100_000_000));
        // As soon as the threshold is crossed, a BAYES alert must appear
        if alerts.iter().any(|a| a.technique == "BAYES") {
            return; // test OK
        }
    }
    panic!("no BAYES alert generated despite a high score");
}

#[test]
fn bayes_alerts_only_once_per_crossing() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event_suspicious(300, 50, 0));
    let mut bayes_count = 0usize;
    for i in 0..30u64 {
        let alerts = engine.on_event(connect_event_external(300, (i + 1) * 100_000_000));
        bayes_count += alerts.iter().filter(|a| a.technique == "BAYES").count();
    }
    assert_eq!(
        bayes_count, 1,
        "the BAYES alert must fire only once per threshold crossing"
    );
}

#[test]
fn a_respawned_process_inherits_the_belief_of_its_entity() {
    // Two processes (pid 400, then 401) with the same (ppid=50, comm): one entity.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event_with_ppid(400, 50, 0));
    engine.on_event(connect_event_external(400, 100_000_000));
    let after_the_first = engine
        .belief_for_pid(400)
        .expect("belief for pid 400 expected")
        .log_odds;

    // The respawn has only executed: its own vector says nothing yet.
    engine.on_event(exec_event_with_ppid(401, 50, 200_000_000));
    let after_the_respawn = engine
        .belief_for_pid(401)
        .expect("belief for pid 401 expected")
        .log_odds;

    assert!(
        (after_the_respawn - after_the_first).abs() < 0.01,
        "the respawn starts from what its entity already showed, not from the prior: \
         {after_the_first} then {after_the_respawn}"
    );
}

const SECOND_NS: u64 = 1_000_000_000;

/// Six connections to one public address, one a second, by `beacon`: either one process
/// that reconnects, or a new child of pid 50 for each connection.
fn six_connections(respawning: bool) -> CorrelationEngine {
    let mut engine = CorrelationEngine::new();
    if !respawning {
        engine.on_event(exec_with_meta(
            meta_full(600, 50, "beacon", 0),
            "/usr/bin/beacon",
        ));
    }
    for i in 0..6u64 {
        let pid = if respawning { 600 + i as u32 } else { 600 };
        let at = i * SECOND_NS;
        if respawning {
            engine.on_event(exec_with_meta(
                meta_full(pid, 50, "beacon", at),
                "/usr/bin/beacon",
            ));
        }
        engine.on_event(connect_to(
            meta_full(pid, 50, "beacon", at + 100_000_000),
            [185, 220, 101, 1],
            4444,
        ));
    }
    engine
}

#[test]
fn a_beacon_that_respawns_for_each_connection_is_scored_like_one_that_reconnects() {
    let reconnecting = six_connections(false).belief_for_pid(600).unwrap().log_odds;
    let respawning = six_connections(true).belief_for_pid(605).unwrap().log_odds;
    assert!(
        (respawning - reconnecting).abs() < 0.05,
        "one process: {reconnecting}; a child per connection: {respawning}"
    );
}

#[test]
fn respawning_adds_up_to_more_than_any_one_child_shows() {
    let mut one_child = CorrelationEngine::new();
    one_child.on_event(exec_with_meta(
        meta_full(600, 50, "beacon", 0),
        "/usr/bin/beacon",
    ));
    one_child.on_event(connect_to(
        meta_full(600, 50, "beacon", 100_000_000),
        [185, 220, 101, 1],
        4444,
    ));
    let alone = one_child.belief_for_pid(600).unwrap().log_odds;
    let together = six_connections(true).belief_for_pid(605).unwrap().log_odds;
    assert!(
        together > alone + 1.0,
        "six children together ({together}) must weigh more than one ({alone})"
    );
}

#[test]
fn the_same_evidence_seen_again_does_not_raise_the_belief() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event_with_ppid(400, 50, 0));
    engine.on_event(connect_event_external(400, 100_000_000));
    let judged_once = engine.belief_for_pid(400).unwrap().log_odds;

    // Events that change nothing in the process's vector: the same destination again
    // would change the count, so these are file opens.
    for i in 0..50u64 {
        engine.on_event(file_read_event(400, 200_000_000 + i * 1_000_000));
    }
    let judged_again = engine.belief_for_pid(400).unwrap().log_odds;

    assert!(
        judged_again <= judged_once,
        "fifty more events of the same behaviour are not fifty more pieces of evidence: \
         {judged_once} then {judged_again}"
    );
}

/// #381: a pid's belief grew with its event rate, the whole window re-added at each event.
/// Before #408 this process crossed `BAYES_THRESHOLD` on its fourth connection
/// (`log_odds` 4.30) though nothing it does is suspicious: a program under Program Files
/// talking to one LAN host. Its vector settles in the 5-14 connection band, whose evidence
/// is counted once however many events keep it there.
#[test]
fn a_chatty_lan_client_on_a_normal_path_never_raises_a_bayes_alert() {
    let mut engine = CorrelationEngine::new();
    let s = 1_000_000_000u64;
    engine.on_event(exec_with_meta(
        meta_full(500, 50, "Spotify.exe", 0),
        "C:\\Program Files\\Spotify\\Spotify.exe",
    ));
    let mut highest = PRIOR_LOG_ODDS;
    for i in 1..=10u64 {
        let alerts = engine.on_event(connect_to(
            meta_full(500, 50, "Spotify.exe", i * s),
            [192, 168, 1, 10],
            443,
        ));
        let log_odds = engine.belief_for_pid(500).unwrap().log_odds;
        highest = highest.max(log_odds);
        assert!(
            !alerts.iter().any(|a| a.technique == "BAYES"),
            "BAYES alert on connection {i} (log_odds={log_odds})"
        );
    }
    let settled = engine.belief_for_pid(500).unwrap().log_odds;
    assert!(
        (settled - highest).abs() < 0.01,
        "once the vector stops changing the belief stops rising: highest {highest}, now {settled}"
    );
}

#[test]
fn a_quiet_sibling_of_the_same_name_does_not_lower_the_belief() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event_with_ppid(400, 50, 0));
    engine.on_event(connect_event_external(400, 100_000_000));
    let suspect_alone = engine.belief_for_pid(400).unwrap().log_odds;

    // A second child of the same parent, same comm, that only opens files.
    engine.on_event(exec_event_with_ppid(402, 50, 150_000_000));
    for i in 0..50u64 {
        engine.on_event(file_read_event(402, 200_000_000 + i * 1_000_000));
    }
    let with_the_sibling = engine.belief_for_pid(400).unwrap().log_odds;

    assert!(
        (with_the_sibling - suspect_alone).abs() < 0.01,
        "a process cannot hide behind a busy harmless sibling: {suspect_alone} then {with_the_sibling}"
    );
}

#[test]
fn exec_without_ppid_keeps_the_belief_on_the_pid_fallback_key() {
    // An exec with ppid 0 (the Windows ETW case) records no pid → entity entry: the
    // belief stays keyed by (pid, comm), and a second pid does not inherit it.
    let mut engine = CorrelationEngine::new();

    engine.on_event(exec_with_meta(meta_full(500, 0, "tool", 0), ""));
    engine.on_event(Event::Connect(ConnectEvent {
        meta: meta_full(500, 0, "tool", 100_000_000),
        daddr: std::net::IpAddr::V4([1, 2, 3, 4].into()),
        dport: 4444,
    }));
    assert!(engine.belief_for_entity(500, "tool").is_some());
    assert!(engine.belief_for_entity(0, "tool").is_none());

    engine.on_event(exec_with_meta(meta_full(501, 0, "tool", 200_000_000), ""));
    engine.on_event(Event::Connect(ConnectEvent {
        meta: meta_full(501, 0, "tool", 300_000_000),
        daddr: std::net::IpAddr::V4([1, 2, 3, 4].into()),
        dport: 4444,
    }));
    assert!(engine.belief_for_entity(501, "tool").is_some());
}

// ── update_belief_with_ml (PR #345 review) ──────────────────────────────────

#[test]
fn update_belief_with_ml_adds_the_llr_exactly_once() {
    // Before the fix, `update_belief_with_ml` re-ran the full decay+feature-LLR
    // update `on_event` already did this cycle, so the hand-calibrated evidence
    // was summed twice and the ML term landed on top of that inflated total.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event_suspicious(600, 50, 0));
    engine.on_event(connect_event_external(600, 100_000_000));
    let before = engine
        .belief_for_pid(600)
        .expect("belief expected")
        .log_odds;

    let terms = engine
        .update_belief_with_ml(600, None, 0.75)
        .expect("belief state exists, must not error");
    let after = engine
        .belief_for_pid(600)
        .expect("belief expected")
        .log_odds;

    assert!(
        (after - (before + 0.75)).abs() < 1e-6,
        "expected exactly +0.75 (the ML term only), got {before} → {after}"
    );
    assert_eq!(terms.log_odds, after, "the returned terms are the belief's");
    assert_eq!(terms.ml, Some(0.75));
}

#[test]
fn update_belief_with_ml_returns_the_strongest_ml_term_not_the_last_one() {
    // The entity keeps the strongest score: a weaker one after it changes nothing, and the
    // returned terms (what the sink logs) say so.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event_suspicious(602, 50, 0));
    engine.on_event(connect_event_external(602, 100_000_000));
    let first = engine.update_belief_with_ml(602, None, 0.5).unwrap();
    let second = engine.update_belief_with_ml(602, None, 0.1).unwrap();

    assert_eq!(second.ml, Some(0.5));
    assert_eq!(second.log_odds, first.log_odds);
}

#[test]
fn update_belief_with_ml_and_alert_emits_bayes_immediately_when_crossing() {
    use crate::bayes::BAYES_THRESHOLD;

    let mut engine = CorrelationEngine::new();
    // Normal path + quick external connect raises log_odds without crossing BAYES_THRESHOLD.
    let alerts = engine.on_event(exec_event(610, 0));
    assert!(!alerts.iter().any(|a| a.technique == "BAYES"));
    let alerts = engine.on_event(connect_event_external(610, 100_000_000));
    assert!(!alerts.iter().any(|a| a.technique == "BAYES"));

    let before = engine.belief_for_pid(610).unwrap().log_odds;
    assert!(before <= BAYES_THRESHOLD);

    // An ML term that tips log_odds over BAYES_THRESHOLD emits BAYES immediately.
    let boost = (BAYES_THRESHOLD - before) + 0.25;
    let (terms, alert) = engine
        .update_belief_with_ml_and_alert(610, None, boost)
        .unwrap();
    assert!(terms.log_odds > BAYES_THRESHOLD);
    assert_eq!(
        alert.as_ref().map(|a| a.technique),
        Some("BAYES"),
        "crossing BAYES_THRESHOLD via ML must emit immediately"
    );

    // A second call at the same level must not double-alert.
    let (_, second_alert) = engine
        .update_belief_with_ml_and_alert(610, None, boost)
        .unwrap();
    assert!(second_alert.is_none());
}

#[test]
fn belief_terms_add_up_to_the_log_odds() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event_suspicious(603, 50, 0));
    engine.on_event(connect_event_external(603, 100_000_000));
    engine.update_belief_with_ml(603, None, 0.4).unwrap();
    assert!(engine.apply_rarity_evidence(603, None));
    let terms = engine.belief_for_pid(603).expect("belief expected").terms();

    let sum = crate::bayes::PRIOR_LOG_ODDS
        + terms.behavior.expect("a vector was judged")
        + terms.ml.expect("a score was folded")
        + terms.rarity;
    assert!(
        (terms.log_odds - sum).abs() < 1e-6,
        "log_odds {} is not the prior plus its terms ({sum}): {terms}",
        terms.log_odds
    );
}

#[test]
fn update_belief_with_ml_for_a_pid_the_bus_never_saw_is_unknown_pid() {
    let mut engine = CorrelationEngine::new();
    assert_eq!(
        engine.update_belief_with_ml(42, None, 0.5),
        Err(MlUpdateError::UnknownPid { pid: 42 })
    );
}

#[test]
fn update_belief_with_ml_after_another_incarnation_of_the_parent_took_the_belief_is_no_belief() {
    // Two children named `x` of two lives of pid 77: the second replaces the belief kept
    // under (77, "x") (#592), so the first child's ML term has nothing to land on.
    let child = |pid: u32, parent_generation: u64, ts_ns: u64| {
        exec_with_meta(
            EventMeta {
                process_generation: Some(u64::from(pid)),
                parent_process_generation: Some(parent_generation),
                ..meta_full(pid, 77, "x", ts_ns)
            },
            "",
        )
    };
    let mut engine = CorrelationEngine::new();
    engine.on_event(child(10, 1, 1_000_000_000));
    engine.on_event(child(11, 2, 2_000_000_000));

    assert_eq!(
        engine.update_belief_with_ml(10, Some(10), 0.5),
        Err(MlUpdateError::NoBelief { pid: 10 })
    );
    assert!(engine.update_belief_with_ml(11, Some(11), 0.5).is_ok());
}

// ── Service main process provenance (issue #652) ───────────────────────────

#[test]
fn a_package_binary_started_by_init_is_a_service_main_process() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_with_meta(
        meta_full(800, 1, "NetworkManager", 0),
        "/usr/sbin/NetworkManager",
    ));
    assert!(engine.is_service_main_process(800, None));
}

#[test]
fn only_the_services_own_process_counts_not_what_it_spawns() {
    // A shell spawned by a compromised daemon runs a trusted binary too, but its
    // parent is the daemon, not init: it stays killable.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_with_meta(meta_full(801, 800, "sh", 0), "/usr/bin/sh"));
    assert!(!engine.is_service_main_process(801, None));
}

#[test]
fn an_untrusted_path_or_an_unknown_one_is_never_a_service_main_process() {
    let mut engine = CorrelationEngine::new();
    // A payload renamed after a service, started by init from /tmp.
    engine.on_event(exec_with_meta(
        meta_full(802, 1, "NetworkManager", 0),
        "/tmp/NetworkManager",
    ));
    // The sensor did not report an image path: not evidence of a service.
    engine.on_event(exec_with_meta(meta_full(803, 1, "chronyd", 0), ""));
    assert!(!engine.is_service_main_process(802, None));
    assert!(!engine.is_service_main_process(803, None));
    assert!(
        !engine.is_service_main_process(804, None),
        "a pid whose exec was never seen is not a service main process"
    );
}

#[test]
fn a_recycled_pid_does_not_inherit_the_service_provenance() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(stamped(
        exec_with_meta(meta_full(805, 1, "crond", 0), "/usr/sbin/crond"),
        1,
    ));
    assert!(engine.is_service_main_process(805, Some(1)));
    assert!(!engine.is_service_main_process(805, Some(2)));
}

#[test]
fn a_reexec_to_an_untrusted_image_clears_the_service_main_entry() {
    // Review of #755 (Sollykhan, 2026-10-19): `service_mains` was insert-only, so a
    // service main later compromised and `exec`'d into something else (same pid,
    // same generation — this is not a fork) kept the kill-gate refusal on its new
    // image forever. A pid stays a service main only as of its most recent exec.
    let mut engine = CorrelationEngine::new();
    engine.on_event(stamped(
        exec_with_meta(meta_full(806, 1, "crond", 0), "/usr/sbin/crond"),
        1,
    ));
    assert!(engine.is_service_main_process(806, Some(1)));

    engine.on_event(stamped(
        exec_with_meta(meta_full(806, 1, "crond", 1), "/tmp/payload"),
        1,
    ));
    assert!(
        !engine.is_service_main_process(806, Some(1)),
        "an exec to an untrusted image on the same pid/generation must drop the \
         service-main entry, not keep protecting the new image"
    );
}

// ── A service main that predates the agent (issue #52) ─────────────────────

#[test]
fn a_service_started_before_the_agent_is_a_service_main_without_its_exec() {
    // The tests above all send the service's exec, which a daemon started at boot never
    // does as far as the agent can see: seeding from /proc is the only way it is known.
    let mut engine = CorrelationEngine::new();
    assert!(!engine.is_service_main_process(2529, Some(7)));
    assert!(engine.seed_service_main(2529, Some(1), Some("/usr/sbin/sshd"), Some(7)));
    assert!(engine.is_service_main_process(2529, Some(7)));
}

#[test]
fn seeding_applies_the_same_test_as_an_exec() {
    let mut engine = CorrelationEngine::new();
    // Not started by init: a child of a daemon.
    assert!(!engine.seed_service_main(2530, Some(2529), Some("/usr/bin/sh"), Some(7)));
    // An untrusted path, whatever the name says.
    assert!(!engine.seed_service_main(2531, Some(1), Some("/tmp/sshd"), Some(7)));
    // A shell or interpreter as the unit's image.
    assert!(!engine.seed_service_main(2532, Some(1), Some("/usr/bin/python3"), Some(7)));
    // Third-party and admin-installed software.
    assert!(!engine.seed_service_main(2533, Some(1), Some("/opt/app/bin/appd"), Some(7)));
    for pid in 2530..=2533 {
        assert!(!engine.is_service_main_process(pid, Some(7)), "pid {pid}");
    }
}

#[test]
fn a_fact_the_agent_could_not_read_is_not_a_reason_to_protect() {
    let mut engine = CorrelationEngine::new();
    assert!(!engine.seed_service_main(2540, None, Some("/usr/sbin/sshd"), Some(7)));
    assert!(!engine.seed_service_main(2541, Some(1), None, Some(7)));
    assert!(!engine.seed_service_main(2542, Some(1), Some(""), Some(7)));
    // No stamp: a lookup could not tell this pid's incarnation from a recycled one.
    assert!(!engine.seed_service_main(2543, Some(1), Some("/usr/sbin/sshd"), None));
    for pid in 2540..=2543 {
        assert!(!engine.is_service_main_process(pid, Some(7)), "pid {pid}");
    }
}

#[test]
fn a_recycled_pid_does_not_inherit_a_seeded_service_main() {
    let mut engine = CorrelationEngine::new();
    assert!(engine.seed_service_main(2550, Some(1), Some("/usr/sbin/crond"), Some(7)));
    assert!(engine.is_service_main_process(2550, Some(7)));
    assert!(!engine.is_service_main_process(2550, Some(8)));
}

#[test]
fn a_reexec_of_a_seeded_service_main_to_an_untrusted_image_clears_it() {
    let mut engine = CorrelationEngine::new();
    assert!(engine.seed_service_main(2560, Some(1), Some("/usr/sbin/crond"), Some(7)));
    engine.on_event(stamped(
        exec_with_meta(meta_full(2560, 1, "crond", 1), "/tmp/payload"),
        7,
    ));
    assert!(
        !engine.is_service_main_process(2560, Some(7)),
        "a compromised daemon that execs a payload must not stay protected because it was seeded"
    );
}

// ── Login session provenance (https://github.com/synthaea-lab/agent/issues/50) ─────────────────────────────────

/// An exec of `image` whose parent the sensor resolved as running `parent_image`.
fn exec_under(pid: u32, ppid: u32, comm: &str, image: &str, parent_image: Option<&str>) -> Event {
    let Event::Exec(mut exec) = exec_with_meta(meta_full(pid, ppid, comm, 0), image) else {
        unreachable!("exec_with_meta builds an Exec event");
    };
    exec.parent_image_path = parent_image.map(str::to_owned);
    Event::Exec(exec)
}

/// The per-connection `[priv]` process the `sshd` listener (pid 900) execs, at
/// Alpine's paths (OpenSSH 10). The listener's own exec is never sent: it starts at
/// boot, before the agent, as in the e2e run <https://github.com/synthaea-lab/agent/issues/50> came from.
fn sshd_session(pid: u32) -> Event {
    exec_under(
        pid,
        900,
        "sshd-session",
        "/usr/lib/ssh/sshd-session",
        Some("/usr/sbin/sshd"),
    )
}

#[test]
fn the_sshd_session_holding_a_login_is_shielded_from_a_bayes_only_kill() {
    // What https://github.com/synthaea-lab/agent/issues/50 observed: `sshd-session` pids under a listener that predates the
    // agent crossed BAYES.
    let mut engine = CorrelationEngine::new();
    engine.on_event(sshd_session(901));
    assert_eq!(
        engine.kill_shield(901, None),
        Some(KillShield::LoginSession)
    );
}

#[test]
fn a_command_run_inside_the_login_session_stays_killable() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(sshd_session(901));
    let session = "/usr/lib/ssh/sshd-session";
    engine.on_event(exec_under(902, 901, "sh", "/bin/sh", Some(session)));
    engine.on_event(exec_under(
        903,
        902,
        "python3",
        "/usr/bin/python3",
        Some("/bin/sh"),
    ));
    assert_eq!(engine.kill_shield(902, None), None);
    assert_eq!(engine.kill_shield(903, None), None);
}

#[test]
fn an_sshd_session_not_execd_by_sshd_is_not_shielded() {
    let mut engine = CorrelationEngine::new();
    let sshd = Some("/usr/sbin/sshd");
    // The name from an untrusted path, under the real listener.
    engine.on_event(exec_under(
        910,
        900,
        "sshd-session",
        "/tmp/sshd-session",
        sshd,
    ));
    // The real binary, exec'd from a user's own shell.
    let real = "/usr/lib/ssh/sshd-session";
    engine.on_event(exec_under(912, 911, "sshd-session", real, Some("/bin/sh")));
    // The real binary under a parent named sshd that lives in /tmp.
    let fake_sshd = Some("/tmp/sshd");
    engine.on_event(exec_under(913, 914, "sshd-session", real, fake_sshd));
    // The real binary under a parent the sensor could not resolve.
    engine.on_event(exec_under(915, 916, "sshd-session", real, None));
    for pid in [910, 912, 913, 915] {
        assert_eq!(engine.kill_shield(pid, None), None, "pid {pid}");
    }
}

#[test]
fn a_reexec_of_the_session_process_drops_its_shield() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(stamped(sshd_session(920), 1));
    assert_eq!(
        engine.kill_shield(920, Some(1)),
        Some(KillShield::LoginSession)
    );
    engine.on_event(stamped(
        exec_under(
            920,
            900,
            "sshd-session",
            "/tmp/payload",
            Some("/usr/sbin/sshd"),
        ),
        1,
    ));
    assert_eq!(engine.kill_shield(920, Some(1)), None);
}

#[test]
fn a_recycled_pid_does_not_inherit_the_login_session_shield() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(stamped(sshd_session(930), 1));
    assert_eq!(engine.kill_shield(930, Some(2)), None);
}

/// The per-connection process before OpenSSH 9.8 (Debian 12's 9.2, the 2026-11-08
/// lab run): the `sshd` listener (pid 900) re-execs its own binary (`sshd -R`), so
/// the session process is `sshd` under `sshd`. As with `sshd_session`, the
/// listener's exec is never sent.
fn reexecd_sshd(pid: u32) -> Event {
    exec_under(pid, 900, "sshd", "/usr/sbin/sshd", Some("/usr/sbin/sshd"))
}

#[test]
fn an_sshd_reexecd_by_the_listener_is_shielded_like_an_sshd_session() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(reexecd_sshd(941));
    assert_eq!(
        engine.kill_shield(941, None),
        Some(KillShield::LoginSession)
    );
}

#[test]
fn the_sshd_listener_started_by_init_stays_a_service_main() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_under(
        900,
        1,
        "sshd",
        "/usr/sbin/sshd",
        Some("/usr/lib/systemd/systemd"),
    ));
    assert_eq!(engine.kill_shield(900, None), Some(KillShield::ServiceMain));
}

#[test]
fn an_sshd_not_reexecd_by_the_listener_is_not_shielded() {
    let mut engine = CorrelationEngine::new();
    let real = "/usr/sbin/sshd";
    // The real binary, started from a user's own shell.
    engine.on_event(exec_under(950, 951, "sshd", real, Some("/bin/bash")));
    // The real binary under a parent named sshd that lives in /tmp.
    engine.on_event(exec_under(952, 953, "sshd", real, Some("/tmp/sshd")));
    // A binary named sshd in /tmp, under the real listener.
    engine.on_event(exec_under(954, 900, "sshd", "/tmp/sshd", Some(real)));
    for pid in [950, 952, 954] {
        assert_eq!(engine.kill_shield(pid, None), None, "pid {pid}");
    }
}

#[test]
fn a_reexec_of_the_reexecd_sshd_drops_its_shield() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(stamped(reexecd_sshd(960), 1));
    assert_eq!(
        engine.kill_shield(960, Some(1)),
        Some(KillShield::LoginSession)
    );
    let payload = exec_under(960, 900, "sshd", "/tmp/payload", Some("/usr/sbin/sshd"));
    engine.on_event(stamped(payload, 1));
    assert_eq!(engine.kill_shield(960, Some(1)), None);
}

#[test]
fn a_recycled_pid_does_not_inherit_the_reexecd_sshd_shield() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(stamped(reexecd_sshd(970), 1));
    assert_eq!(engine.kill_shield(970, Some(2)), None);
}

#[test]
fn a_shell_or_interpreter_started_by_init_is_not_a_service_main_process() {
    // Review of #755 (Sollykhan, 2026-10-19): a systemd unit's `ExecStart` can be a
    // shell or interpreter (`ExecStart=/usr/bin/python3 /var/tmp/x.py`) just as
    // easily as a real daemon's own binary. The interpreter, not the script, is
    // what execs with ppid 1 — without this exclusion every payload run that way
    // would be permanently immune to the BAYES kill gate.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_with_meta(
        meta_full(807, 1, "python3", 0),
        "/usr/bin/python3",
    ));
    engine.on_event(exec_with_meta(
        meta_full(808, 1, "bash", 0),
        "/usr/bin/bash",
    ));
    assert!(!engine.is_service_main_process(807, None));
    assert!(!engine.is_service_main_process(808, None));
}

#[test]
fn opt_and_usr_local_are_not_service_main_paths() {
    // Review of #755 (Sollykhan, 2026-10-19): /opt/ and /usr/local/ host
    // third-party and admin-installed software as easily as a root attacker's own
    // unit — being under either is not evidence of being the kind of system-
    // installed service the broader name-exclusion check was designed to rule out a
    // masquerade for.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_with_meta(
        meta_full(809, 1, "kworkerd", 0),
        "/usr/local/bin/kworkerd",
    ));
    engine.on_event(exec_with_meta(meta_full(810, 1, "x", 0), "/opt/x/x"));
    assert!(!engine.is_service_main_process(809, None));
    assert!(!engine.is_service_main_process(810, None));
}

// ── Package-manager provenance (the kill shield for enabling response) ───────

/// An exec whose image is `image`, under an ordinary non-init parent (a package manager is
/// run by a shell, not started by init). `comm` is deliberately `pkg`, not the manager's
/// name: the shield keys on the image, never on `comm`.
fn manager_exec(pid: u32, image: &str) -> Event {
    exec_with_meta(meta_full(pid, 1000, "pkg", 0), image)
}

#[test]
fn a_package_manager_at_a_trusted_path_is_shielded_from_a_bayes_only_kill() {
    for image in [
        "/usr/bin/apt-get",
        "/usr/bin/dpkg",
        "/usr/bin/pip3",
        "/usr/bin/npm",
        "/usr/lib/apt/methods/https",
        r"C:\Program Files\WindowsApps\Microsoft.DesktopAppInstaller_1.22.0_x64__8wekyb3d8bbwe\winget.exe",
        r"C:\Windows\System32\msiexec.exe",
    ] {
        let mut engine = CorrelationEngine::new();
        engine.on_event(manager_exec(1001, image));
        assert_eq!(
            engine.kill_shield(1001, None),
            Some(KillShield::PackageManager),
            "{image}"
        );
    }
}

/// An exec of `image` with an explicit `argv`, under a shell parent — for the
/// interpreter-hosted managers (`node /usr/bin/npm`, `python -m pip`) the shield reads.
fn manager_exec_argv(pid: u32, image: &str, argv: &[&str]) -> Event {
    let Event::Exec(mut exec) = exec_with_meta(meta_full(pid, 1000, "pkg", 0), image) else {
        unreachable!("exec_with_meta builds an Exec event");
    };
    exec.argv = argv.iter().map(|part| (*part).to_owned()).collect();
    Event::Exec(exec)
}

#[test]
fn node_running_the_npm_wrapper_is_shielded() {
    // `npm`'s `/usr/bin/npm` shebang re-execs `/usr/bin/node /usr/bin/npm …` in place
    // (debian12, 2026-12-01): the image becomes the generic interpreter, and the shield reads
    // the first-party script from the exec-time argv.
    let mut engine = CorrelationEngine::new();
    engine.on_event(manager_exec_argv(
        1013,
        "/usr/bin/node",
        &["node", "/usr/bin/npm", "install", "isarray"],
    ));
    assert_eq!(
        engine.kill_shield(1013, None),
        Some(KillShield::PackageManager)
    );
}

#[test]
fn the_npm_wrapper_reexecing_node_stays_shielded() {
    // Both execs are the same pid: the `/usr/bin/npm` wrapper, then its node re-exec. An
    // image-only check would clear the shield on the node re-exec; the argv keeps it.
    let mut engine = CorrelationEngine::new();
    engine.on_event(stamped(
        manager_exec_argv(1014, "/usr/bin/npm", &["npm"]),
        1,
    ));
    assert_eq!(
        engine.kill_shield(1014, Some(1)),
        Some(KillShield::PackageManager)
    );
    engine.on_event(stamped(
        manager_exec_argv(1014, "/usr/bin/node", &["node", "/usr/bin/npm", "install"]),
        1,
    ));
    assert_eq!(
        engine.kill_shield(1014, Some(1)),
        Some(KillShield::PackageManager),
        "the node re-exec runs npm, so the shield must survive it"
    );
}

#[test]
fn node_running_a_payload_script_is_not_shielded() {
    // The anti-spoof boundary for the interpreter case: a generic interpreter running a
    // non-package-manager script is not shielded, even with a manager path appended.
    let mut engine = CorrelationEngine::new();
    engine.on_event(manager_exec_argv(
        1015,
        "/usr/bin/node",
        &["node", "/tmp/evil.js"],
    ));
    engine.on_event(manager_exec_argv(
        1016,
        "/usr/bin/node",
        &["node", "/tmp/evil.js", "/usr/bin/npm"],
    ));
    // A virtualenv python under $HOME whose link the sensor could not resolve is not
    // shielded either: the unresolved image is a path under a user directory (#453).
    engine.on_event(manager_exec_argv(
        1017,
        "/home/bob/venv/bin/python",
        &["python", "-m", "pip", "install", "six"],
    ));
    for pid in [1015, 1016, 1017] {
        assert_eq!(engine.kill_shield(pid, None), None, "pid {pid}");
    }
}

/// [`manager_exec_argv`] with the symlink-resolved image the Linux sensor reads from
/// `/proc/<pid>/exe` (`ExecEvent::image_realpath`).
fn resolved_exec_argv(pid: u32, image: &str, realpath: &str, argv: &[&str]) -> Event {
    let Event::Exec(mut exec) = manager_exec_argv(pid, image, argv) else {
        unreachable!("manager_exec_argv builds an Exec event");
    };
    exec.image_realpath = Some(realpath.to_owned());
    Event::Exec(exec)
}

#[test]
fn a_virtualenv_python_running_pip_is_shielded_by_its_resolved_image() {
    // `python3 -m venv` makes `venv/bin/python` a symlink to the system interpreter; the exec
    // reports the symlink (debian12, 2026-12-01: `file=/tmp/vp/bin/python`) and the kernel
    // resolves it to `/usr/bin/python3.11` (#453).
    let mut engine = CorrelationEngine::new();
    engine.on_event(resolved_exec_argv(
        1018,
        "/tmp/vp/bin/python",
        "/usr/bin/python3.11",
        &["/tmp/vp/bin/python", "-m", "pip", "install", "six"],
    ));
    assert_eq!(
        engine.kill_shield(1018, None),
        Some(KillShield::PackageManager)
    );
}

#[test]
fn a_python_that_resolves_to_a_user_directory_is_not_shielded() {
    // The anti-spoof boundary the realpath keeps: a `/tmp/python` payload that is a real file
    // (or a link to one) resolves under a writable directory, so `-m pip` on its argv buys
    // nothing. Neither does a resolved interpreter that is not a Python, nor a trusted
    // interpreter running a module other than pip.
    let mut engine = CorrelationEngine::new();
    engine.on_event(resolved_exec_argv(
        1019,
        "/tmp/python",
        "/tmp/python",
        &["python", "-m", "pip", "install", "six"],
    ));
    engine.on_event(resolved_exec_argv(
        1020,
        "/tmp/vp/bin/python",
        "/tmp/evil/python3",
        &["python", "-m", "pip", "install", "six"],
    ));
    engine.on_event(resolved_exec_argv(
        1021,
        "/tmp/vp/bin/python",
        "/usr/bin/python3.11",
        &["python", "/tmp/evil.py"],
    ));
    for pid in [1019, 1020, 1021] {
        assert_eq!(engine.kill_shield(pid, None), None, "pid {pid}");
    }
}

#[test]
fn a_renamed_package_manager_in_a_writable_location_is_not_shielded() {
    // The anti-spoof boundary: a copy under /tmp, a user directory, or a writable subtree of
    // C:\Windows is not shielded, exactly like the service-main and login-session shields.
    let mut engine = CorrelationEngine::new();
    engine.on_event(manager_exec(1002, "/tmp/apt-get"));
    engine.on_event(manager_exec(1003, "/home/bob/.local/bin/pip3"));
    engine.on_event(manager_exec(1004, r"C:\Windows\Temp\winget.exe"));
    engine.on_event(manager_exec(1005, "/usr/../tmp/dpkg"));
    for pid in [1002, 1003, 1004, 1005] {
        assert_eq!(engine.kill_shield(pid, None), None, "pid {pid}");
    }
}

#[test]
fn a_child_the_installer_execs_into_stays_killable() {
    // msiexec/winget spawns the downloaded installer or a shell: that image is not a package
    // manager, so it is not shielded — like a service main's children.
    let mut engine = CorrelationEngine::new();
    engine.on_event(manager_exec(1006, r"C:\Windows\System32\msiexec.exe"));
    engine.on_event(exec_with_meta(
        meta_full(1007, 1006, "setup", 0),
        r"C:\Users\x\AppData\Local\Temp\setup.exe",
    ));
    engine.on_event(exec_with_meta(meta_full(1008, 1006, "sh", 0), "/bin/sh"));
    assert_eq!(
        engine.kill_shield(1006, None),
        Some(KillShield::PackageManager)
    );
    assert_eq!(engine.kill_shield(1007, None), None);
    assert_eq!(engine.kill_shield(1008, None), None);
}

#[test]
fn a_reexec_into_an_untrusted_image_clears_the_package_manager_shield() {
    // Same lesson as the service-main re-exec (review of #755): a pid that ran a package
    // manager and then execs into a payload (same pid, same generation) must lose the shield.
    let mut engine = CorrelationEngine::new();
    engine.on_event(stamped(manager_exec(1009, "/usr/bin/apt-get"), 1));
    assert_eq!(
        engine.kill_shield(1009, Some(1)),
        Some(KillShield::PackageManager)
    );
    engine.on_event(stamped(
        exec_with_meta(meta_full(1009, 1000, "sh", 0), "/tmp/payload"),
        1,
    ));
    assert_eq!(engine.kill_shield(1009, Some(1)), None);
}

#[test]
fn a_recycled_pid_does_not_inherit_the_package_manager_shield() {
    let mut engine = CorrelationEngine::new();
    engine.on_event(stamped(manager_exec(1010, "/usr/bin/apt-get"), 1));
    assert_eq!(engine.kill_shield(1010, Some(2)), None);
}

/// Drives `pid` over `BAYES_THRESHOLD` with repeated external connections, returning whether
/// a `BAYES` alert surfaced. The same shape `bayes_alerts_on_threshold_crossing` uses.
fn drive_belief_over_bayes(engine: &mut CorrelationEngine, pid: u32) -> bool {
    (0..40u64).any(|i| {
        engine
            .on_event(connect_event_external(pid, (i + 1) * 100_000_000))
            .iter()
            .any(|alert| alert.technique == "BAYES")
    })
}

#[test]
fn a_package_manager_that_crosses_bayes_still_escalates_but_is_shielded_from_the_kill() {
    // winget.exe reached P=98% (log_odds 3.75) on a stock Windows 11 install (benign-winget,
    // 2026-12-01), with its full evidence including the ML term — its image path is trusted,
    // so behaviour alone stays under the threshold, as a package manager's should. The belief
    // still crosses and the BAYES verdict still surfaces for the analyst; the shield refuses
    // only the kill, not the escalation.
    let mut engine = CorrelationEngine::new();
    engine.on_event(manager_exec(1011, "/usr/bin/apt-get"));
    engine.on_event(connect_event_external(1011, 100_000_000));
    engine
        .update_belief_with_ml(1011, None, 5.0)
        .expect("the belief exists for the package manager's entity");
    let alerts = engine.on_event(connect_event_external(1011, 200_000_000));
    let bayes = alerts.iter().find(|alert| alert.technique == "BAYES");
    assert!(
        bayes.is_some(),
        "the BAYES verdict must still surface — the shield does not suppress the escalation"
    );
    // The verdict says how much of it is the model's (agent#465: the ML term tipped package
    // managers over the threshold, and nothing in the alert showed it).
    let message = &bayes.expect("checked above").message;
    assert!(
        message.contains(", behavior=") && message.contains(", ml=+5.00, rarity=+0.00)"),
        "the BAYES message carries the belief's terms: {message}"
    );
    assert_eq!(
        engine.kill_shield(1011, None),
        Some(KillShield::PackageManager),
        "escalated, but the kill is refused"
    );
}

#[test]
fn a_real_dropper_crosses_bayes_and_stays_killable() {
    // The contrast that proves detection is not weakened: a payload from a user directory
    // crosses the same belief and is NOT shielded — the kill still lands.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_event_suspicious(1012, 1000, 0));
    assert!(
        drive_belief_over_bayes(&mut engine, 1012),
        "the dropper's belief must cross BAYES"
    );
    assert_eq!(
        engine.kill_shield(1012, None),
        None,
        "a real dropper is never shielded"
    );
}

#[test]
fn a_daemon_that_shares_an_interpreter_family_prefix_still_qualifies() {
    // Review of #755 (old-dov, 2026-10-19): a bare `starts_with` on the family
    // list over-matches a real daemon that happens to share a prefix with an
    // interpreter name — php-fpm (the PHP-FPM master, #478's web host context)
    // is not a script runner, and losing its service-main status would make it
    // killable on a BAYES crossing again, the opposite of what this guard is
    // for. Only a bare family name or a version suffix (digits and `.`) counts
    // as the interpreter itself.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_with_meta(
        meta_full(811, 1, "php-fpm8.4", 0),
        "/usr/sbin/php-fpm8.4",
    ));
    engine.on_event(exec_with_meta(
        meta_full(812, 1, "nodm", 0),
        "/usr/bin/nodm",
    ));
    assert!(engine.is_service_main_process(811, None));
    assert!(engine.is_service_main_process(812, None));

    // The actual interpreter, with or without a version suffix, still does not.
    engine.on_event(exec_with_meta(
        meta_full(813, 1, "php8.4", 0),
        "/usr/bin/php8.4",
    ));
    assert!(!engine.is_service_main_process(813, None));
}

#[test]
fn interpreters_the_blocklist_used_to_miss_are_now_excluded() {
    // Review of #755 (old-dov and SherlockOmss, 2026-10-19): a handful of real
    // script runners had no version-suffix convention `INTERPRETER_FAMILIES` could already
    // tolerate (`nodejs`, the only Node.js binary name some Debian/Ubuntu
    // packages ship) or weren't in either list at all (`php-cgi`, which runs
    // scripts, unlike the `php-fpm` daemon the previous test pins as protected).
    // Each used to let a unit `ExecStart=`ing it through as a "service main",
    // making any payload run through it permanently immune to the BAYES kill
    // gate — the same class of hole #652 exists to close.
    let mut engine = CorrelationEngine::new();
    for (pid, name, path) in [
        (814, "nodejs", "/usr/bin/nodejs"),
        (815, "php-cgi8.4", "/usr/bin/php-cgi8.4"),
        (816, "lua5.4", "/usr/bin/lua5.4"),
        (817, "tclsh8.6", "/usr/bin/tclsh8.6"),
        (818, "pypy3", "/usr/bin/pypy3"),
    ] {
        engine.on_event(exec_with_meta(meta_full(pid, 1, name, 0), path));
        assert!(
            !engine.is_service_main_process(pid, None),
            "{name} must not be classed as a service main"
        );
    }

    // `php-fpm` (the daemon) does not share the `php-cgi` family prefix, so it
    // is unaffected by giving `php-cgi` its own entry.
    engine.on_event(exec_with_meta(
        meta_full(819, 1, "php-fpm8.4", 0),
        "/usr/sbin/php-fpm8.4",
    ));
    assert!(engine.is_service_main_process(819, None));

    // Documented, not fixed by this PR (the kill-gate design Consequences): a network tool
    // run directly by a unit is not a known shell/interpreter/daemon name, so
    // it still passes as a "service main". Pinning this is deliberate — it is
    // the unbounded-tail gap the kill-gate design names explicitly, not a regression to
    // catch, and a future narrowing of the blocklist should not close it by
    // accident without updating that documentation.
    engine.on_event(exec_with_meta(
        meta_full(820, 1, "socat", 0),
        "/usr/bin/socat",
    ));
    assert!(engine.is_service_main_process(820, None));
}

// ── BAYES_NAME_EXCLUSIONS (issue #212) ──────────────────────────────────────

#[test]
fn wget_from_a_trusted_path_never_alerts_bayes() {
    // Issue #212: a bare `wget -T 3 -O /dev/null http://1.1.1.1/` crossed
    // BAYES_THRESHOLD purely from "quick connect after spawn" + "external
    // destination" — features that don't distinguish beaconing malware from
    // any CLI network tool.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_with_meta(
        meta_full(500, 50, "wget", 0),
        "/usr/bin/wget",
    ));
    for i in 0..20u64 {
        let connect = connect_to(
            meta_full(500, 50, "wget", (i + 1) * 100_000_000),
            [1, 1, 1, 1],
            80,
        );
        let alerts = engine.on_event(connect);
        assert!(
            !alerts.iter().any(|a| a.technique == "BAYES"),
            "a trusted wget must never trigger the BAYES false positive"
        );
    }
}

#[test]
fn chronyd_without_an_observed_exec_never_alerts_bayes() {
    // Issue #212: chronyd is already running when the agent starts (no
    // ExecEvent is ever seen for it — see `prime_proc_lineage` in
    // sensor-linux) — its periodic NTP resync connects alone crossed
    // BAYES_THRESHOLD with zero user action.
    let mut engine = CorrelationEngine::new();
    for i in 0..20u64 {
        let connect = connect_to(
            meta_full(600, 0, "chronyd", i * 1_000_000_000),
            [162, 159, 200, 1],
            123,
        );
        let alerts = engine.on_event(connect);
        assert!(
            !alerts.iter().any(|a| a.technique == "BAYES"),
            "chronyd's periodic resync must never alert BAYES"
        );
    }
}

#[test]
fn masqueraded_wget_from_an_untrusted_path_still_alerts_bayes() {
    // A payload renamed "wget" in /tmp must not inherit the exclusion
    // (name-only exclusions are a trivial bypass) — same masquerade
    // regression as `masqueraded_ignored_name_is_still_correlated` in
    // tests/rules.rs.
    let mut engine = CorrelationEngine::new();
    engine.on_event(exec_with_meta(meta_full(700, 50, "wget", 0), "/tmp/wget"));
    for i in 0..20u64 {
        let connect = connect_to(
            meta_full(700, 50, "wget", (i + 1) * 100_000_000),
            [1, 1, 1, 1],
            80,
        );
        let alerts = engine.on_event(connect);
        if alerts.iter().any(|a| a.technique == "BAYES") {
            return; // test OK
        }
    }
    panic!("a payload masquerading as wget from /tmp must still be able to alert BAYES");
}
