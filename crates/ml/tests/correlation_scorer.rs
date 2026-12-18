//! Inference parity seam for T2: `ml::CorrelationScorer` (Rust feature extraction
//! from an `EventBus`, then `ort`) must reproduce the scores the training-side
//! runtime produces (Python feature extraction through onnxruntime), pinned by
//! `crates/ml/tests/fixtures/correlation_scorer_golden.jsonl` and its
//! `ml/tests/fixtures/generators/gen_correlation_scorer_golden.py` generator.
//!
//! The counterpart of `scorer.rs` for the correlation model: `features_golden`
//! pins the vector, this pins the score the shipped runtime computes from a window
//! of events — including the `MIN_EVENT_COUNT` gate, where the scorer returns
//! `None` and the model is never asked.

use std::{net::Ipv4Addr, time::Duration};

use event_window::EventBus;
use ml::{CorrelationScorer, ScorerError};
use schema::{ConnectEvent, Event, EventMeta, ExecEvent, FileOpenEvent, User};
use serde_json::Value;

fn fixture_path(name: &str) -> String {
    format!("{}/tests/fixtures/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn scorer() -> CorrelationScorer {
    let model = std::fs::read(fixture_path("correlation_scorer.onnx")).unwrap();
    CorrelationScorer::from_onnx_bytes(&model).expect("fixture model must load")
}

fn meta(pid: u32, ts_ns: u64) -> EventMeta {
    EventMeta {
        pid,
        user: User::Unix { uid: 0, gid: 0 },
        timestamp_ns: ts_ns,
        comm: "proc".into(),
        ..schema::fixtures::meta()
    }
}

/// Build an `Event` from one golden event object (the flat schema the generator writes:
/// `type` in exec/connect/fileopen, `pid`, `ts_ns`, plus `daddr_v4`/`dport` or `flags`).
fn event_from_json(e: &Value) -> Event {
    let pid = e["pid"].as_u64().unwrap() as u32;
    let ts = e["ts_ns"].as_u64().unwrap();
    match e["type"].as_str().unwrap() {
        "exec" => Event::Exec(ExecEvent {
            meta: meta(pid, ts),
            ..schema::fixtures::exec()
        }),
        "connect" => {
            let o = e["daddr_v4"].as_array().unwrap();
            let addr = Ipv4Addr::new(
                o[0].as_u64().unwrap() as u8,
                o[1].as_u64().unwrap() as u8,
                o[2].as_u64().unwrap() as u8,
                o[3].as_u64().unwrap() as u8,
            );
            Event::Connect(ConnectEvent {
                meta: meta(pid, ts),
                daddr: addr.into(),
                dport: e["dport"].as_u64().unwrap() as u16,
            })
        }
        "fileopen" => Event::FileOpen(FileOpenEvent {
            meta: meta(pid, ts),
            path: String::new(),
            flags: e["flags"].as_u64().unwrap() as u32,
        }),
        other => panic!("unknown golden event type {other:?}"),
    }
}

fn golden_lines() -> Vec<Value> {
    std::fs::read_to_string(fixture_path("correlation_scorer_golden.jsonl"))
        .unwrap()
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("invalid golden line"))
        .collect()
}

#[test]
fn scores_match_onnxruntime_reference() {
    let scorer = scorer();
    // f32 inference vs the f32 golden: only rounding should differ.
    const TOL: f32 = 1e-5;
    let mut scored = 0;
    let mut gated = 0;
    for row in golden_lines() {
        let pid = row["pid"].as_u64().unwrap() as u32;
        // A fresh, wide window per case: the fixture never relies on eviction.
        let mut bus = EventBus::new(Duration::from_secs(24 * 3600));
        for e in row["events"].as_array().unwrap() {
            bus.push(event_from_json(e));
        }
        let got = scorer.score(&bus, pid, None).unwrap();
        match row["score"].as_f64() {
            None => {
                assert!(
                    got.is_none(),
                    "pid {pid}: expected gated (None), got {got:?}",
                );
                gated += 1;
            }
            Some(expected) => {
                let got = got.expect("expected a score, scorer gated");
                assert!(
                    (got - expected as f32).abs() <= TOL,
                    "score drifted for pid {pid}: ort={got} reference={expected}",
                );
                scored += 1;
            }
        }
    }
    // Guardrail: a truncated or mis-pathed golden file must not pass silently.
    assert!(
        scored >= 4,
        "suspicious golden file: only {scored} scored cases"
    );
    assert!(
        gated >= 1,
        "golden file should exercise the gate at least once"
    );
}

#[test]
fn score_explained_agrees_with_score_and_attributes() {
    let scorer = scorer();
    for row in golden_lines() {
        if row["score"].is_null() {
            continue;
        }
        let pid = row["pid"].as_u64().unwrap() as u32;
        let mut bus = EventBus::new(Duration::from_secs(24 * 3600));
        for e in row["events"].as_array().unwrap() {
            bus.push(event_from_json(e));
        }
        let bare = scorer.score(&bus, pid, None).unwrap().unwrap();
        let explained = scorer.score_explained(&bus, pid, None, 3).unwrap().unwrap();
        assert_eq!(
            bare, explained.value,
            "explained score must equal bare score"
        );
        assert!(explained.attributions.len() <= 3);
        for w in explained.attributions.windows(2) {
            assert!(w[0].contribution.abs() >= w[1].contribution.abs());
        }
        for a in &explained.attributions {
            assert!(
                ml::features::correlation::FEATURE_NAMES.contains(&a.feature.as_str()),
                "unknown feature {:?}",
                a.feature,
            );
        }
    }
}

#[test]
fn gate_returns_none_before_the_model_runs() {
    let scorer = scorer();
    let mut bus = EventBus::new(Duration::from_secs(3600));
    bus.push(event_from_json(
        &serde_json::json!({"type":"exec","pid":42,"ts_ns":0}),
    ));
    bus.push(event_from_json(
        &serde_json::json!({"type":"connect","pid":42,"ts_ns":1_000_000_000,"daddr_v4":[1,1,1,1],"dport":53}),
    ));
    // Two events < MIN_EVENT_COUNT.
    assert!(scorer.score(&bus, 42, None).unwrap().is_none());
    assert!(scorer.score_explained(&bus, 42, None, 3).unwrap().is_none());
}

#[test]
fn wrong_feature_arity_is_rejected() {
    // The cmdline scorer model is 9 features — loading it as a correlation scorer
    // (8 features) must fail at load, not mis-score silently.
    let model = std::fs::read(fixture_path("cmdline_scorer.onnx")).unwrap();
    assert!(CorrelationScorer::from_onnx_bytes(&model).is_err());
}

#[test]
fn the_additive_model_loads_only_with_eight_features() {
    // An additive ensemble (one TreeEnsembleRegressor, `scores` its output) declaring the
    // 8-column input this extractor produces: it loads, with or without metadata.
    let model = std::fs::read(fixture_path("additive_gbm_tiny.onnx")).unwrap();
    assert!(CorrelationScorer::from_onnx_bytes(&model).is_ok());
    let metadata = br#"{"threshold": -0.05}"#;
    assert!(CorrelationScorer::from_onnx_bytes_with_metadata(&model, Some(metadata)).is_ok());
    // The same graph declaring 7 columns is refused on feature arity.
    let narrow = with_input_width(&model, 7);
    assert!(matches!(
        CorrelationScorer::from_onnx_bytes(&narrow),
        Err(ScorerError::FeatureArity {
            model: 7,
            extractor: 8
        })
    ));
}

#[test]
fn set_and_reset_threshold_restores_shipped_default() {
    let model = std::fs::read(fixture_path("additive_gbm_tiny.onnx")).unwrap();
    let metadata = br#"{"threshold": -0.05}"#;
    let mut s = CorrelationScorer::from_onnx_bytes_with_metadata(&model, Some(metadata)).unwrap();
    assert_eq!(s.default_threshold(), Some(-0.05));
    assert_eq!(s.threshold(), Some(-0.05));
    assert!(!s.reset_threshold_to_default());

    assert!(!s.set_threshold(f32::NAN));
    assert_eq!(s.threshold(), Some(-0.05));

    assert!(s.set_threshold(-0.02));
    assert_eq!(s.threshold(), Some(-0.02));
    assert_eq!(s.default_threshold(), Some(-0.05));

    assert!(s.reset_threshold_to_default());
    assert_eq!(s.threshold(), Some(-0.05));
    assert!(!s.reset_threshold_to_default());
}

#[test]
fn score_to_llr_calibrated_centers_at_active_threshold() {
    let model = std::fs::read(fixture_path("additive_gbm_tiny.onnx")).unwrap();
    let metadata =
        br#"{"threshold": -0.02034, "llr_gain": 20.0, "llr_max": 0.5, "llr_min": -0.25}"#;
    let mut s = CorrelationScorer::from_onnx_bytes_with_metadata(&model, Some(metadata)).unwrap();

    // Continuous at the conformal boundary: no step-function jump when threshold < 0.
    assert!(s.score_to_llr_calibrated(-0.02034).abs() < 1e-6);

    // Borderline score (e.g. benign pip at -0.0240, 0.00366 below threshold) ramps smoothly
    // instead of saturating at +0.50.
    let borderline = s.score_to_llr_calibrated(-0.0240);
    assert!((borderline - 0.0732).abs() < 1e-3, "got {borderline}");

    // Strongly anomalous score (>= 0.025 below threshold) still reaches the full +0.50 cap.
    assert_eq!(s.score_to_llr_calibrated(-0.050), 0.5);

    // Hot-reloading the site threshold re-centers the LLR ramp automatically.
    assert!(s.set_threshold(-0.050));
    assert!(s.score_to_llr_calibrated(-0.050).abs() < 1e-6);
    assert!((s.score_to_llr_calibrated(-0.055) - 0.10).abs() < 1e-5);

    // Legacy scorer without metadata threshold stays centered at 0.0.
    let legacy = CorrelationScorer::from_onnx_bytes(&model).unwrap();
    assert_eq!(legacy.threshold(), None);
    assert_eq!(legacy.score_to_llr_calibrated(0.0), 0.0);
    assert_eq!(legacy.score_to_llr_calibrated(-0.025), 0.5);
}

/// The fixture with its input `X` declared `width` columns wide. The graph declares `X` as
/// `[N, 8]`: the second dimension is `dim { dim_value: 8 }`, bytes `0a 02 08 08`, which occurs
/// once in the file, and the width is its last byte.
fn with_input_width(model: &[u8], width: u8) -> Vec<u8> {
    let pattern = [0x0a, 0x02, 0x08, 0x08];
    let hits: Vec<usize> = model
        .windows(pattern.len())
        .enumerate()
        .filter(|(_, w)| *w == pattern)
        .map(|(at, _)| at)
        .collect();
    let [at] = hits.as_slice() else {
        panic!(
            "expected one declaration of X's width, found {}",
            hits.len()
        );
    };
    let mut patched = model.to_vec();
    patched[at + pattern.len() - 1] = width;
    patched
}

#[test]
fn garbage_model_fails_closed() {
    assert!(CorrelationScorer::from_onnx_bytes(b"not a model").is_err());
}
