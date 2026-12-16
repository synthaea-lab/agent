//! The health beacon's wire shape beyond what the transport test pins (issue #76):
//! the rarity counters are additive, so a beacon from an agent that predates them still parses.

use schema::HealthBeacon;

fn beacon_json(extra: &str) -> String {
    format!(
        r#"{{"timestamp_ns":1790756620574604200,"agent_version":"0.1.0","sensors":[],
        "spool_bytes":1024,"spool_dropped":0,"enrich_dropped":3{extra}}}"#
    )
}

#[test]
fn a_beacon_from_an_agent_without_the_rarity_counters_parses_with_zeros() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json("")).unwrap();
    assert_eq!(
        (
            beacon.rarity_applied,
            beacon.rarity_withheld,
            beacon.rarity_unapplied
        ),
        (0, 0, 0)
    );
    assert_eq!(beacon.enrich_dropped, 3);
}

#[test]
fn the_rarity_counters_round_trip() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json(
        r#","rarity_applied":7,"rarity_withheld":11,"rarity_unapplied":2"#,
    ))
    .unwrap();
    assert_eq!(
        (
            beacon.rarity_applied,
            beacon.rarity_withheld,
            beacon.rarity_unapplied
        ),
        (7, 11, 2)
    );
    let back: HealthBeacon =
        serde_json::from_str(&serde_json::to_string(&beacon).unwrap()).unwrap();
    assert_eq!(back, beacon);
}

// The self-protection and eviction counters (issue #863) are additive in the same way.

#[test]
fn a_beacon_from_an_agent_without_the_self_protection_counters_parses_with_zeros() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json(
        r#","rarity_applied":7,"rarity_withheld":11,"rarity_unapplied":2"#,
    ))
    .unwrap();
    assert_eq!(
        (
            beacon.watchdog_restarts,
            beacon.tamper_events,
            beacon.parent_image_evicted_live,
            beacon.parent_image_evicted_dead
        ),
        (0, 0, 0, 0)
    );
    assert_eq!(
        beacon.rarity_applied, 7,
        "the counters already there are untouched"
    );
}

#[test]
fn the_self_protection_and_eviction_counters_round_trip() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json(
        r#","watchdog_restarts":3,"tamper_events":5,
        "parent_image_evicted_live":13,"parent_image_evicted_dead":209000"#,
    ))
    .unwrap();
    assert_eq!(
        (
            beacon.watchdog_restarts,
            beacon.tamper_events,
            beacon.parent_image_evicted_live,
            beacon.parent_image_evicted_dead
        ),
        (3, 5, 13, 209_000)
    );
    let back: HealthBeacon =
        serde_json::from_str(&serde_json::to_string(&beacon).unwrap()).unwrap();
    assert_eq!(back, beacon);
}

// The on-device IOC engine counters (issue #60) are additive in the same way.

#[test]
fn a_beacon_from_an_agent_without_the_ioc_counters_parses_with_zeros() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json("")).unwrap();
    assert_eq!(
        (beacon.ioc_own_skipped, beacon.ioc_sibling_skipped),
        (0, 0),
        "the own-traffic skips (#1061) are additive too"
    );
    assert_eq!(
        (
            beacon.ioc_indicators,
            beacon.ioc_findings,
            beacon.ioc_cooled_down
        ),
        (0, 0, 0)
    );
}

#[test]
fn the_ioc_counters_survive_a_round_trip() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json(
        r#","ioc_indicators":12000,"ioc_findings":4,"ioc_cooled_down":31,"ioc_own_skipped":6,"ioc_sibling_skipped":2"#,
    ))
    .unwrap();
    assert_eq!(
        (
            beacon.ioc_indicators,
            beacon.ioc_findings,
            beacon.ioc_cooled_down
        ),
        (12_000, 4, 31)
    );
    assert_eq!((beacon.ioc_own_skipped, beacon.ioc_sibling_skipped), (6, 2));
    let back: HealthBeacon =
        serde_json::from_str(&serde_json::to_string(&beacon).unwrap()).unwrap();
    assert_eq!(back, beacon);
}

// The alert-log loss counter (#167) is additive in the same way.

#[test]
fn a_beacon_from_an_agent_without_the_alert_log_loss_counter_parses_with_zero() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json("")).unwrap();
    assert_eq!(beacon.alerts_dropped, 0);
}

#[test]
fn the_alert_log_loss_counter_round_trips() {
    let beacon: HealthBeacon =
        serde_json::from_str(&beacon_json(r#","alerts_dropped":8"#)).unwrap();
    assert_eq!(beacon.alerts_dropped, 8);
    let back: HealthBeacon =
        serde_json::from_str(&serde_json::to_string(&beacon).unwrap()).unwrap();
    assert_eq!(back, beacon);
}

// The eBPF ring loss counters (#335) are additive in the same way.

#[test]
fn a_beacon_from_an_agent_without_the_ring_loss_counters_parses_with_zero() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json("")).unwrap();
    assert_eq!((beacon.ring_dropped, beacon.exec_ring_dropped), (0, 0));
    assert_eq!(beacon.syscall_exit_dropped, 0);
}

#[test]
fn the_ring_loss_counters_round_trip() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json(
        r#","ring_dropped":51064213,"exec_ring_dropped":7,"syscall_exit_dropped":12"#,
    ))
    .unwrap();
    assert_eq!(
        (
            beacon.ring_dropped,
            beacon.exec_ring_dropped,
            beacon.syscall_exit_dropped
        ),
        (51_064_213, 7, 12)
    );
    let back: HealthBeacon =
        serde_json::from_str(&serde_json::to_string(&beacon).unwrap()).unwrap();
    assert_eq!(back, beacon);
}

// The Windows ETW shedding counters (issue #178) are additive in the same way.

/// The ETW shedding counts, in beacon order.
fn etw_shed(beacon: &HealthBeacon) -> [u64; 7] {
    [
        beacon.etw_pid_cache_evicted,
        beacon.etw_silo_evicted,
        beacon.etw_marks_dropped,
        beacon.etw_quarantine_unremembered,
        beacon.etw_registry_unresolved_writes,
        beacon.etw_registry_keys_evicted,
        beacon.etw_registry_names_truncated,
    ]
}

#[test]
fn a_beacon_from_an_agent_without_the_etw_shedding_counters_parses_with_zeros() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json("")).unwrap();
    assert_eq!(etw_shed(&beacon), [0; 7]);
}

#[test]
fn the_etw_shedding_counters_round_trip() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json(
        r#","etw_pid_cache_evicted":21,"etw_silo_evicted":22,
        "etw_marks_dropped":23,"etw_quarantine_unremembered":24,
        "etw_registry_unresolved_writes":25,"etw_registry_keys_evicted":26,
        "etw_registry_names_truncated":27"#,
    ))
    .unwrap();
    assert_eq!(etw_shed(&beacon), [21, 22, 23, 24, 25, 26, 27]);
    let back: HealthBeacon =
        serde_json::from_str(&serde_json::to_string(&beacon).unwrap()).unwrap();
    assert_eq!(back, beacon);
}

/// What became of the command lines the Windows ETW sensor could not read, in beacon order.
fn etw_cmdlines(beacon: &HealthBeacon) -> [u64; 3] {
    [
        beacon.etw_cmdlines_from_creation,
        beacon.etw_cmdlines_lost,
        beacon.etw_creation_cmdlines_shed,
    ]
}

#[test]
fn a_beacon_from_an_agent_without_the_etw_command_line_counters_parses_with_zeros() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json("")).unwrap();
    assert_eq!(etw_cmdlines(&beacon), [0; 3]);
}

/// What the correlator's bounded state shed (#354), in beacon order.
fn correlator_shed(beacon: &HealthBeacon) -> [u64; 5] {
    [
        beacon.web_shell_pending_overflow,
        beacon.web_shell_requests_evicted,
        beacon.web_shell_late_window_expired,
        beacon.udp_send_repeats_suppressed,
        beacon.udp_send_flows_evicted,
    ]
}

#[test]
fn a_beacon_from_an_agent_without_the_correlator_counters_parses_with_zeros() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json("")).unwrap();
    assert_eq!(correlator_shed(&beacon), [0; 5]);
}

#[test]
fn the_correlator_counters_round_trip() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json(
        r#","web_shell_pending_overflow":41,"web_shell_requests_evicted":42,
        "web_shell_late_window_expired":43,"udp_send_repeats_suppressed":44,
        "udp_send_flows_evicted":45"#,
    ))
    .unwrap();
    assert_eq!(correlator_shed(&beacon), [41, 42, 43, 44, 45]);
    let back: HealthBeacon =
        serde_json::from_str(&serde_json::to_string(&beacon).unwrap()).unwrap();
    assert_eq!(back, beacon);
}

#[test]
fn the_etw_command_line_counters_round_trip() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json(
        r#","etw_cmdlines_from_creation":28,"etw_cmdlines_lost":29,
        "etw_creation_cmdlines_shed":30"#,
    ))
    .unwrap();
    assert_eq!(etw_cmdlines(&beacon), [28, 29, 30]);
    let back: HealthBeacon =
        serde_json::from_str(&serde_json::to_string(&beacon).unwrap()).unwrap();
    assert_eq!(back, beacon);
}

#[test]
fn a_beacon_from_an_agent_without_the_reorder_counters_parses_with_zero() {
    let beacon: HealthBeacon = serde_json::from_str(&beacon_json("")).unwrap();
    assert_eq!((beacon.reorder_late, beacon.reorder_forced), (0, 0));
}

#[test]
fn the_reorder_counters_round_trip() {
    let beacon: HealthBeacon =
        serde_json::from_str(&beacon_json(r#","reorder_late":31,"reorder_forced":32"#)).unwrap();
    assert_eq!((beacon.reorder_late, beacon.reorder_forced), (31, 32));
    let back: HealthBeacon =
        serde_json::from_str(&serde_json::to_string(&beacon).unwrap()).unwrap();
    assert_eq!(back, beacon);
}
