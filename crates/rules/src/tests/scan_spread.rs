//! SCAN-SPREAD (T1046/T1210, #465): many distinct destinations, one port, in a short
//! window. The false positives the benign corpus surfaced matter as much as the scan: a
//! package manager fanning out to its registries and CDN mirrors, and the port-0
//! source-address-selection probes glibc's `getaddrinfo` emits — neither is a scanner,
//! while a renamed binary and a genuine spreader still must fire.

use super::*;
use crate::Alert;

const MS: u64 = 1_000_000;

/// The SCAN-SPREAD alerts (`T1046/T1210`; the vertical rule's own tag is `T1046`).
fn spread(alerts: Vec<Alert>) -> Vec<Alert> {
    alerts
        .into_iter()
        .filter(|a| a.technique == "T1046/T1210")
        .collect()
}

/// An exec of `image_path` with `argv`, for `pid`, so the scan rules learn whether the
/// pid is a package manager (`policy::exec_is_package_manager`) before it connects.
fn exec_image_argv(pid: u32, image_path: &str, argv: &[&str]) -> ExecEvent {
    let mut event = exec_event_full(pid, 1, "install", argv.join(" ").as_str(), 0);
    event.image_path = image_path.to_string();
    event.argv = argv.iter().map(|a| (*a).to_string()).collect();
    event
}

/// `count` connects from `pid` to `count` distinct hosts on `port`, one every 10 ms.
fn fan_out(state: &mut RuleState, pid: u32, comm: &str, port: u16, count: u16) -> Vec<Alert> {
    let mut alerts = Vec::new();
    for i in 0..count {
        alerts.extend(state.on_connect(&connect_event_full(
            pid,
            comm,
            [10, 1, (i >> 8) as u8, i as u8],
            port,
            u64::from(i) * 10 * MS,
        )));
    }
    spread(alerts)
}

/// How many distinct destinations trip the rule, with headroom.
const OVER_THRESHOLD: u16 = SCAN_SPREAD_THRESHOLD as u16 + 5;

#[test]
fn a_spreader_hitting_many_hosts_on_one_port_alerts() {
    // The control: an unknown process with the exact shape the rule exists for still fires.
    let mut state = RuleState::new();
    let alerts = fan_out(&mut state, 700, "bot", 23, OVER_THRESHOLD);
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    assert!(
        alerts[0].message.contains("on port 23"),
        "{}",
        alerts[0].message
    );
}

#[test]
fn a_package_manager_fanning_out_to_its_registries_does_not_alert() {
    // `npm` re-execs `/usr/bin/node /usr/bin/npm install …` in place: the image is the
    // generic interpreter, so the argv is what proves it is a package manager.
    let mut state = RuleState::new();
    state.on_exec(&exec_image_argv(
        701,
        "/usr/bin/node",
        &["node", "/usr/bin/npm", "install", "isarray"],
    ));
    assert!(fan_out(&mut state, 701, "npm", 443, OVER_THRESHOLD).is_empty());
}

#[test]
fn a_direct_package_manager_image_does_not_alert() {
    // `apt-get update` fans out to the mirror and its back ends directly, image-keyed.
    let mut state = RuleState::new();
    state.on_exec(&exec_image_argv(
        702,
        "/usr/bin/apt-get",
        &["apt-get", "update"],
    ));
    assert!(fan_out(&mut state, 702, "apt-get", 443, OVER_THRESHOLD).is_empty());
}

#[test]
fn a_scanner_renamed_to_a_package_manager_in_tmp_still_alerts() {
    // Anti-spoof: the name is `npm` but the image is at an untrusted path, so it is not a
    // package manager and the fan-out fires exactly as an unnamed spreader would.
    let mut state = RuleState::new();
    state.on_exec(&exec_image_argv(703, "/tmp/npm", &["/tmp/npm", "install"]));
    assert_eq!(fan_out(&mut state, 703, "npm", 23, OVER_THRESHOLD).len(), 1);
}

#[test]
fn a_package_manager_that_re_execs_into_a_payload_is_no_longer_shielded() {
    // The installer runs, then execs a shell that scans: the second image is not a package
    // manager, so the re-exec clears the shield and the scan fires.
    let mut state = RuleState::new();
    state.on_exec(&exec_image_argv(
        704,
        "/usr/bin/apt-get",
        &["apt-get", "install"],
    ));
    state.on_exec(&exec_image_argv(704, "/tmp/payload", &["/tmp/payload"]));
    assert_eq!(
        fan_out(&mut state, 704, "apt-get", 23, OVER_THRESHOLD).len(),
        1
    );
}

#[test]
fn the_glibc_source_address_selection_probe_does_not_alert() {
    // The port-0 regression (#465): `getaddrinfo` fans a port-0 probe to every address an
    // answer resolved to. Counting them read an ordinary name resolution as a scan on
    // "port 0"; a genuine scanner never targets port 0.
    let mut state = RuleState::new();
    assert!(fan_out(&mut state, 705, "curl", 0, OVER_THRESHOLD).is_empty());
}

#[test]
fn the_same_hosts_on_a_real_port_show_the_port_0_exclusion_is_specific() {
    // The exclusion is the port, not the hosts: the identical fan-out on a real port fires.
    let mut state = RuleState::new();
    assert!(fan_out(&mut state, 706, "curl", 0, OVER_THRESHOLD).is_empty());
    let mut other = RuleState::new();
    assert_eq!(
        fan_out(&mut other, 706, "curl", 4444, OVER_THRESHOLD).len(),
        1
    );
}

#[test]
fn the_windows_system_process_is_excluded() {
    let mut state = RuleState::new();
    assert!(fan_out(&mut state, 4, "System", 23, OVER_THRESHOLD).is_empty());
}
