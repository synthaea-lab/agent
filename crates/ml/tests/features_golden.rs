//! Golden test for the cmdline features.
//!
//! Consumes `tests/fixtures/features_golden.jsonl`, first written by the Python extractor the ml
//! repo had and kept here as a snapshot of the values (the training now reads the agent's own
//! vectors, `agent ml-features cmdline`).
//!
//! If this breaks, `ml::features::cmdline::extract_features` changed: the ONNX models were
//! trained on the old vectors. If the change is intentional, update the golden file AND
//! retrain the models.

use ml::features::cmdline::{FEATURE_NAMES, extract_features};

/// A fixture of this crate's `tests/fixtures/`, pinned here since the Python extractors that
/// used to generate it are gone.
fn fixture(path: &str) -> String {
    let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{}: {e}", full.display()))
}

const GOLDEN_PATH: &str = "tests/fixtures/features_golden.jsonl";

/// The golden file is f64 (written by Python); the extractor computes in f32. Tolerance is loose
/// relative to f32 rounding (~1e-7) but strict relative to any real definition drift.
fn close(got: f32, expected: f64) -> bool {
    let expected32 = expected as f32;
    (got - expected32).abs() <= 1e-4 * expected32.abs().max(1.0)
}

#[test]
fn parity_with_cmdline_py() {
    let golden = fixture(GOLDEN_PATH);
    let mut cases = 0;
    for line in golden.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).expect("invalid golden line");
        let cmdline = row["cmdline"].as_str().expect("cmdline field");
        let expected: Vec<f64> = row["features"]
            .as_array()
            .expect("features field")
            .iter()
            .map(|v| v.as_f64().expect("non-numeric feature"))
            .collect();
        assert_eq!(expected.len(), FEATURE_NAMES.len());

        let got = extract_features(cmdline);
        for (i, name) in FEATURE_NAMES.iter().enumerate() {
            assert!(
                close(got[i], expected[i]),
                "feature `{name}` drifted for {cmdline:?}: \
                 got={} golden={} — see tests/fixtures/features_golden.jsonl",
                got[i],
                expected[i],
            );
        }
        cases += 1;
    }
    // Guardrail: an empty or mis-pathed golden file must not pass silently.
    assert!(cases >= 20, "suspicious golden file: only {cases} cases");
}
