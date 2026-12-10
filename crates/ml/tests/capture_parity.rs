//! Capture-format golden (issue #109): the agent's `events.jsonl` — `schema::Event`
//! as serde serializes it — must flow through the correlator window into the pinned
//! 8-feature vectors.
//!
//! Consumes `tests/fixtures/capture_events.jsonl` (the wire format) and
//! `tests/fixtures/capture_correlation_golden.jsonl` (`{pid, features}` per PID), first
//! written by the Python aggregator the ml repo had and kept here as a snapshot of the values
//! (the training now reads the agent's own vectors, `agent ml-features correlation`).
//!
//! A break here means the Rust `Event` deserialization, `EventBus`, or
//! `features::correlation` changed: the T2 model was trained on the old vectors, so a
//! deliberate change means updating the golden AND retraining.

use std::time::Duration;

use event_window::EventBus;
use ml::features::correlation::{FEATURE_NAMES, extract_features};
use schema::Event;

/// A fixture of this crate's `tests/fixtures/`, pinned here since the Python extractors that
/// used to generate it are gone.
fn fixture(path: &str) -> String {
    let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{}: {e}", full.display()))
}

const EVENTS_PATH: &str = "tests/fixtures/capture_events.jsonl";
/// In this crate's `tests/fixtures/`.
const GOLDEN_PATH: &str = "tests/fixtures/capture_correlation_golden.jsonl";

#[test]
fn vectors_match_python_aggregator() {
    let events = fixture(EVENTS_PATH);
    let golden = fixture(GOLDEN_PATH);
    // One 60 s window (matches CorrelationEngine::new and the generator): every
    // fixture event fits inside it, so no eviction and the per-PID windows agree.
    let mut bus = EventBus::new(Duration::from_secs(60));
    for line in events.lines().filter(|l| !l.trim().is_empty()) {
        // Deserializing straight into Event is half the point — it pins the wire
        // format (identity under `meta`, `daddr` a string, `file_open` tag).
        let event: Event =
            serde_json::from_str(line).expect("events.jsonl line is a schema::Event");
        bus.push(event);
    }

    let mut checked = 0;
    for line in golden.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let pid = row["pid"].as_u64().unwrap() as u32;
        let expected: Vec<f64> = row["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_f64().unwrap())
            .collect();
        assert_eq!(expected.len(), FEATURE_NAMES.len());

        let got = extract_features(&bus, pid, None);
        for (i, name) in FEATURE_NAMES.iter().enumerate() {
            // Counts and spans are exact integers/ratios here — no float slack needed
            // beyond f32 rounding on span_s.
            assert!(
                (got[i] as f64 - expected[i]).abs() <= 1e-4,
                "pid {pid} feature `{name}` drifted: got={} golden={}",
                got[i],
                expected[i],
            );
        }
        checked += 1;
    }
    assert!(
        checked >= 4,
        "suspicious golden file: only {checked} PID vectors"
    );
}
