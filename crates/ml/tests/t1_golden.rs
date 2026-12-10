//! Python/Rust parity for the T1 behavior vector (issue #617).
//!
//! Consumes `ml/tests/fixtures/t1_events.jsonl` (the agent's wire format) and
//! `ml/tests/fixtures/t1_golden.jsonl` (`{pid, process_generation, features[17]}` per
//! incarnation), both written by `ml/tests/fixtures/generators/gen_t1_golden.py`. The Python
//! counterpart is `ml/tests/test_t1_parity.py`.
//!
//! A break here means `ml::features::t1` (or one of the three blocks it assembles, or the
//! `EventBus` incarnation filter) has drifted from `synthaea_ml.features.t1`: a T1 model
//! would score vectors it never saw in training. Fix the divergence, or, if the change is
//! intentional, regenerate the fixtures AND retrain.

use std::time::Duration;

use event_window::EventBus;
use ml::features::t1::{FEATURE_COUNT, FEATURE_NAMES, extract_features};
use schema::Event;

/// In this crate's `tests/fixtures/`.

/// A fixture of this crate's `tests/fixtures/`, pinned here since the Python extractors that
/// used to generate it are gone.
fn fixture(path: &str) -> String {
    let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{}: {e}", full.display()))
}

const EVENTS_PATH: &str = "tests/fixtures/t1_events.jsonl";
/// In this crate's `tests/fixtures/`.
const GOLDEN_PATH: &str = "tests/fixtures/t1_golden.jsonl";

/// The golden file is f64 (Python); Rust computes in f32.
fn close(got: f32, expected: f64) -> bool {
    let expected32 = expected as f32;
    (got - expected32).abs() <= 1e-4 * expected32.abs().max(1.0)
}

#[test]
fn vectors_match_the_python_t1_features() {
    let events = fixture(EVENTS_PATH);
    let golden = fixture(GOLDEN_PATH);
    // One 60 s window: every fixture event fits, so no eviction and the per-incarnation
    // windows agree with the Python dataset builder's.
    let mut bus = EventBus::new(Duration::from_secs(60));
    for line in events.lines().filter(|l| !l.trim().is_empty()) {
        let event: Event =
            serde_json::from_str(line).expect("t1_events.jsonl line is a schema::Event");
        bus.push(event);
    }

    let mut checked = 0;
    for line in golden.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let pid = u32::try_from(row["pid"].as_u64().unwrap()).unwrap();
        let generation = row["process_generation"].as_u64();
        let expected: Vec<f64> = row["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_f64().unwrap())
            .collect();
        assert_eq!(expected.len(), FEATURE_COUNT);

        let got = extract_features(&bus, pid, generation)
            .unwrap_or_else(|| panic!("pid {pid} gen {generation:?}: no exec in the window"));
        for (i, name) in FEATURE_NAMES.iter().enumerate() {
            assert!(
                close(got[i], expected[i]),
                "pid {pid} gen {generation:?} feature `{name}` drifted from t1.py: \
                 Rust={} Python={} — check ml/tests/fixtures/t1_golden.jsonl",
                got[i],
                expected[i],
            );
        }
        checked += 1;
    }
    // Guardrail: an empty or mis-pathed fixture must not pass silently.
    assert!(
        checked >= 6,
        "suspicious golden file: only {checked} incarnations"
    );
}
