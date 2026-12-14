//! `agent ml-features snapshots`: several correlation vectors per process incarnation, taken at
//! the instants the agent scores a process while it runs.

use std::time::Duration;

use ml::export::{SnapshotOptions, correlation_snapshots, correlation_vectors};
use serde_json::Value;

const CAPTURE_EVENTS: &str = "tests/fixtures/capture_events.jsonl";
const SEC: u64 = 1_000_000_000;

fn fixture(path: &str) -> String {
    let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{}: {e}", full.display()))
}

fn meta(pid: u32, generation: Option<u64>, ts_ns: u64) -> String {
    let generation = generation.map_or(String::new(), |g| format!(r#","process_generation":{g}"#));
    format!(
        r#""meta":{{"pid":{pid},"ppid":1,"user":{{"os":"unix","uid":0,"gid":0}},"timestamp_ns":{ts_ns},"comm":"p"{generation}}}"#
    )
}

fn exec(pid: u32, generation: Option<u64>, ts_ns: u64) -> String {
    format!(
        r#"{{"type":"exec",{},"image_path":"/usr/bin/p","cmdline":"p","argv":["p"]}}"#,
        meta(pid, generation, ts_ns)
    )
}

fn connect(pid: u32, generation: Option<u64>, ts_ns: u64, dport: u16) -> String {
    format!(
        r#"{{"type":"connect",{},"daddr":"203.0.113.9","dport":{dport}}}"#,
        meta(pid, generation, ts_ns)
    )
}

fn snapshots(capture: &str, options: &SnapshotOptions) -> Vec<Value> {
    let mut out = Vec::new();
    correlation_snapshots(capture.as_bytes(), &mut out, options).expect("snapshots");
    String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn features(row: &Value) -> Vec<f64> {
    row["features"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_f64().unwrap())
        .collect()
}

#[test]
fn the_last_instant_of_a_process_is_its_final_vector() {
    // The earlier export gives one vector per pid at its last event: the last snapshot of
    // each process must be that vector, so the two exports cannot drift apart.
    let capture = fixture(CAPTURE_EVENTS);
    let options = SnapshotOptions::standard();
    let rows = snapshots(&capture, &options);

    let mut finals = Vec::new();
    correlation_vectors(capture.as_bytes(), &mut finals, options.window, 1).unwrap();
    let finals: Vec<Value> = String::from_utf8(finals)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(!finals.is_empty());
    for expected in &finals {
        let pid = expected["pid"].as_u64().unwrap();
        let last = rows
            .iter()
            .rfind(|r| r["pid"].as_u64() == Some(pid))
            .unwrap_or_else(|| panic!("no snapshot for pid {pid}"));
        assert_eq!(features(last), features(expected), "pid {pid}");
    }
}

#[test]
fn instants_are_bounded_unique_and_ascending() {
    // One pid, 100 events, a connect every fifth.
    let mut lines = vec![exec(10, Some(1), SEC)];
    for i in 1..100u64 {
        lines.push(if i % 5 == 0 {
            connect(10, Some(1), SEC + i * 100_000_000, 443)
        } else {
            exec(10, Some(1), SEC + i * 100_000_000)
        });
    }
    let capture = lines.join("\n");
    let options = SnapshotOptions {
        window: Duration::from_secs(60),
        min_events: 1,
        connect_instants: 4,
        regular_instants: 6,
    };
    let rows = snapshots(&capture, &options);

    // At most 4 connects + 6 regular + the last one.
    assert!(rows.len() <= 11, "{} instants", rows.len());
    let ts: Vec<u64> = rows.iter().map(|r| r["ts_ns"].as_u64().unwrap()).collect();
    assert!(ts.windows(2).all(|w| w[0] < w[1]), "{ts:?}");
    // The first and the last event are instants.
    assert_eq!(ts[0], SEC);
    assert_eq!(*ts.last().unwrap(), SEC + 99 * 100_000_000);
    // The first 4 connects are instants: events 5, 10, 15 and 20.
    for k in 1..=4u64 {
        assert!(ts.contains(&(SEC + 5 * k * 100_000_000)), "connect {k}");
    }
}

#[test]
fn a_reused_pid_is_two_incarnations() {
    // Pid 7 is reused: generation 1 makes three connections, generation 2 none.
    let capture = [
        exec(7, Some(1), SEC),
        connect(7, Some(1), 2 * SEC, 443),
        connect(7, Some(1), 3 * SEC, 444),
        connect(7, Some(1), 4 * SEC, 445),
        exec(7, Some(2), 5 * SEC),
        exec(7, Some(2), 6 * SEC),
    ]
    .join("\n");
    let rows = snapshots(&capture, &SnapshotOptions::standard());
    let last_of = |generation: u64| {
        rows.iter()
            .rfind(|r| r["generation"].as_u64() == Some(generation))
            .unwrap_or_else(|| panic!("no snapshot of generation {generation}"))
    };
    let one = features(last_of(1));
    let two = features(last_of(2));
    // feature order: spawn_count, connect_count, ...
    assert_eq!(one[1], 3.0, "generation 1 made 3 connections");
    assert_eq!(two[1], 0.0, "generation 2 must not inherit them");
    assert_eq!(two[0], 2.0, "generation 2 exec'd twice");
}

#[test]
fn the_window_ends_at_the_instant_and_drops_older_events() {
    // A connection, then another 120 s later: at the second, a 60 s window holds one.
    let capture = [
        exec(9, None, SEC),
        connect(9, None, 2 * SEC, 443),
        connect(9, None, 122 * SEC, 444),
    ]
    .join("\n");
    let rows = snapshots(&capture, &SnapshotOptions::standard());
    let last = rows.last().unwrap();
    assert_eq!(last["ts_ns"].as_u64().unwrap(), 122 * SEC);
    assert_eq!(features(last)[1], 1.0, "only the connection of the window");
    // The instant at the first connection still sees its own.
    let at_first = rows
        .iter()
        .find(|r| r["ts_ns"].as_u64() == Some(2 * SEC))
        .unwrap();
    assert_eq!(features(at_first)[1], 1.0);
    assert!(rows[0]["generation"].is_null());
}

#[test]
fn min_events_leaves_out_the_early_instants() {
    let capture = [
        exec(3, None, SEC),
        exec(3, None, 2 * SEC),
        exec(3, None, 3 * SEC),
    ]
    .join("\n");
    let options = SnapshotOptions {
        min_events: 3,
        ..SnapshotOptions::standard()
    };
    let rows = snapshots(&capture, &options);
    assert_eq!(
        rows.len(),
        1,
        "only the instant with 3 events in its window"
    );
    assert_eq!(rows[0]["ts_ns"].as_u64().unwrap(), 3 * SEC);
}
