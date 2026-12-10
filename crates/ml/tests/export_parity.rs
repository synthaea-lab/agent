//! `agent ml-features` against the Python goldens that used to pin a second copy of the
//! extractors: the export must give the numbers the Python side computed, so a dataset built
//! through it is the dataset the models were trained on.
//!
//! Reads fixtures of the `ml` sibling repo, skips without it.

use std::time::Duration;

use ml::export::{cmdline_vectors, correlation_vectors};

const CMDLINE_GOLDEN: &str = "tests/fixtures/features_golden.jsonl";
const CAPTURE_EVENTS: &str = "tests/fixtures/capture_events.jsonl";
const CAPTURE_GOLDEN: &str = "tests/fixtures/capture_correlation_golden.jsonl";

fn close(got: f64, expected: f64) -> bool {
    (got - expected).abs() <= 1e-4 * expected.abs().max(1.0)
}

#[test]
fn cmdline_export_matches_the_python_golden() {
    let golden = siblings::require!("ml", CMDLINE_GOLDEN);
    let rows: Vec<serde_json::Value> = golden
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let input: String = rows
        .iter()
        .map(|r| format!("{}\n", serde_json::to_string(&r["cmdline"]).unwrap()))
        .collect();

    let mut out = Vec::new();
    let n = cmdline_vectors(input.as_bytes(), &mut out).unwrap();
    assert_eq!(n, rows.len());
    let got: Vec<Vec<f64>> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert!(
        got.len() >= 20,
        "suspicious golden file: {} cases",
        got.len()
    );
    for (row, got) in rows.iter().zip(&got) {
        let expected: Vec<f64> = row["features"]
            .as_array()
            .unwrap()
            .iter()
            .map(|v| v.as_f64().unwrap())
            .collect();
        for (i, (g, e)) in got.iter().zip(&expected).enumerate() {
            assert!(
                close(*g, *e),
                "feature {i} of {}: {g} vs {e}",
                row["cmdline"]
            );
        }
    }
}

#[test]
fn correlation_export_matches_the_python_aggregator() {
    let events = siblings::require!("ml", CAPTURE_EVENTS);
    let golden = siblings::require!("ml", CAPTURE_GOLDEN);

    let mut out = Vec::new();
    let summary =
        correlation_vectors(events.as_bytes(), &mut out, Duration::from_secs(60), 1).unwrap();
    assert_eq!(
        summary.skipped_lines, 0,
        "every fixture line is a schema::Event"
    );
    let exported: Vec<serde_json::Value> = String::from_utf8(out)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();

    let mut checked = 0;
    for line in golden.lines().filter(|l| !l.trim().is_empty()) {
        let row: serde_json::Value = serde_json::from_str(line).unwrap();
        let pid = row["pid"].as_u64().unwrap();
        let ours = exported
            .iter()
            .find(|r| r["pid"].as_u64() == Some(pid))
            .unwrap_or_else(|| panic!("the export has no vector for pid {pid}"));
        assert_eq!(ours["feature_names"].as_array().unwrap().len(), 8);
        let expected = row["features"].as_array().unwrap();
        let got = ours["features"].as_array().unwrap();
        for (i, (g, e)) in got.iter().zip(expected).enumerate() {
            assert!(
                close(g.as_f64().unwrap(), e.as_f64().unwrap()),
                "pid {pid} feature {i}: {g} vs {e}"
            );
        }
        checked += 1;
    }
    assert!(
        checked >= 4,
        "suspicious golden file: only {checked} vectors"
    );
}

#[test]
fn a_higher_min_events_drops_the_small_processes() {
    let events = siblings::require!("ml", CAPTURE_EVENTS);
    let count = |min: usize| {
        let mut out = Vec::new();
        correlation_vectors(events.as_bytes(), &mut out, Duration::from_secs(60), min)
            .unwrap()
            .vectors
    };
    assert!(count(1) > 0);
    assert!(count(1_000_000) == 0);
    assert!(count(2) <= count(1));
}
