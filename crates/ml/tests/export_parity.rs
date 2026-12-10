//! `agent ml-features` against the Python goldens that used to pin a second copy of the
//! extractors: the export must give the numbers the Python side computed, so a dataset built
//! through it is the dataset the models were trained on.
//!
//! The fixtures are this crate's own (`tests/fixtures/`), pinned since the Python extractors that
//! generated them are gone.

use std::time::Duration;

use ml::export::{
    IncarnationOptions, cmdline_vectors, correlation_vectors, incarnation_records, lineage_vectors,
    rarity_vectors,
};

/// A fixture of this crate's `tests/fixtures/`, pinned here since the Python extractors that
/// used to generate it are gone.
fn fixture(path: &str) -> String {
    let full = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(path);
    std::fs::read_to_string(&full).unwrap_or_else(|e| panic!("{}: {e}", full.display()))
}

const CMDLINE_GOLDEN: &str = "tests/fixtures/features_golden.jsonl";
const CAPTURE_EVENTS: &str = "tests/fixtures/capture_events.jsonl";
const CAPTURE_GOLDEN: &str = "tests/fixtures/capture_correlation_golden.jsonl";

fn close(got: f64, expected: f64) -> bool {
    (got - expected).abs() <= 1e-4 * expected.abs().max(1.0)
}

#[test]
fn cmdline_export_matches_the_python_golden() {
    let golden = fixture(CMDLINE_GOLDEN);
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
    let events = fixture(CAPTURE_EVENTS);
    let golden = fixture(CAPTURE_GOLDEN);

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
    let events = fixture(CAPTURE_EVENTS);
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

fn jsonl(text: &str) -> Vec<serde_json::Value> {
    text.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect()
}

fn numbers(value: &serde_json::Value) -> Vec<f64> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_f64().unwrap())
        .collect()
}

#[test]
fn lineage_export_matches_the_golden() {
    let rows = jsonl(&fixture("tests/fixtures/lineage_golden.jsonl"));
    let input: String = rows.iter().map(|r| format!("{}\n", r["event"])).collect();
    let mut out = Vec::new();
    assert_eq!(
        lineage_vectors(input.as_bytes(), &mut out).unwrap(),
        rows.len()
    );
    let got = jsonl(&String::from_utf8(out).unwrap());
    assert!(
        got.len() >= 10,
        "suspicious golden file: {} cases",
        got.len()
    );
    for (row, got) in rows.iter().zip(&got) {
        assert_eq!(numbers(got), numbers(&row["features"]), "{}", row["name"]);
    }
}

#[test]
fn rarity_export_matches_the_golden() {
    let rows = jsonl(&fixture("tests/fixtures/rarity_golden.jsonl"));
    let mut snapshots = String::new();
    let mut input = String::new();
    for (id, row) in rows.iter().enumerate() {
        let snapshot = if row["snapshot"].is_null() {
            serde_json::Value::Null
        } else {
            let s = &row["snapshot"];
            snapshots.push_str(&format!(
                "{}\n",
                serde_json::json!({"id": id, "hosts_covered": s["hosts_covered"], "common": s["common"]})
            ));
            serde_json::json!(id)
        };
        input.push_str(&format!(
            "{}\n",
            serde_json::json!({"sha256": row["sha256"], "snapshot": snapshot, "min_hosts": row["min_hosts"]})
        ));
    }
    let mut out = Vec::new();
    rarity_vectors(snapshots.as_bytes(), input.as_bytes(), &mut out).unwrap();
    let got = jsonl(&String::from_utf8(out).unwrap());
    assert!(
        got.len() >= 10,
        "suspicious golden file: {} cases",
        got.len()
    );
    for (row, got) in rows.iter().zip(&got) {
        assert_eq!(numbers(got), numbers(&row["features"]), "{}", row["name"]);
    }
}

#[test]
fn a_rarity_line_naming_a_missing_snapshot_is_refused() {
    let mut out = Vec::new();
    let err = rarity_vectors(
        &b""[..],
        &b"{\"sha256\": null, \"snapshot\": 7, \"min_hosts\": 1}\n"[..],
        &mut out,
    )
    .unwrap_err();
    assert!(err.to_string().contains("no snapshot 7"), "{err}");
}

#[test]
fn incarnation_records_match_the_t1_golden() {
    let events = fixture("tests/fixtures/t1_events.jsonl");
    let golden = jsonl(&fixture("tests/fixtures/t1_golden.jsonl"));
    let mut out = Vec::new();
    let summary = incarnation_records(
        events.as_bytes(),
        &mut out,
        IncarnationOptions {
            window: Some(Duration::from_secs(60)),
            min_events: 1,
            require_exec: true,
        },
    )
    .unwrap();
    assert_eq!(summary.skipped_lines, 0);
    let got = jsonl(&String::from_utf8(out).unwrap());
    assert_eq!(got.len(), golden.len(), "one record per golden incarnation");
    for row in &golden {
        let record = got
            .iter()
            .find(|r| {
                r["pid"] == row["pid"] && r["process_generation"] == row["process_generation"]
            })
            .unwrap_or_else(|| panic!("no record for {row}"));
        let (want, have) = (numbers(&row["features"]), numbers(&record["features"]));
        assert_eq!(have.len(), 17);
        for (i, (g, e)) in have.iter().zip(&want).enumerate() {
            assert!(close(*g, *e), "{} feature {i}: {g} vs {e}", row["pid"]);
        }
        assert_eq!(numbers(&record["correlation_features"]), have[9..].to_vec());
    }
}

#[test]
fn incarnations_without_a_window_score_each_one_alone_and_may_lack_an_exec() {
    let events = fixture("tests/fixtures/capture_events.jsonl");
    let mut with = Vec::new();
    let mut without = Vec::new();
    let options = |require_exec| IncarnationOptions {
        window: None,
        min_events: 1,
        require_exec,
    };
    let a = incarnation_records(events.as_bytes(), &mut with, options(false)).unwrap();
    let b = incarnation_records(events.as_bytes(), &mut without, options(true)).unwrap();
    assert!(a.records >= b.records && b.records > 0);
    let records = jsonl(&String::from_utf8(without).unwrap());
    assert!(
        records
            .iter()
            .all(|r| r.get("features").is_some() && r["cmdline"].is_string())
    );
}
