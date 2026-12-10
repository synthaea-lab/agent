//! `Forest::score` must reproduce the `scores` output of the ONNX graph.
//!
//! The agent used to execute every model through onnxruntime and now walks the trees
//! itself. `fixtures/forest_score_reference.jsonl` holds what onnxruntime (the
//! training-side runtime, in Python) scored for a few hundred inputs per fixture model,
//! written by `tools/gen-forest-score-reference.py`; this test checks the forest against it.
//!
//! The inputs are not drawn from a model's training range: each value is zero, a small
//! integer, a fraction, a large number, a negative number, or NaN (written as `null`),
//! because a bad input must score the same in both engines too. NaN takes the false branch
//! in both (the models set no `nodes_missing_value_tracks_true`).
//!
//! The reference records the sha256 of each model it was made from: a fixture model that
//! changes without the reference being regenerated fails here instead of passing against
//! stale scores.
//!
//! When the first version of this walk replaced onnxruntime, the same comparison ran live
//! against onnxruntime on 8 models (these 4, the `ml` registry's two cmdline models, the
//! correlation model of `correlation-iforest-linux` 0.1.0 and a T1 model), 4,000 inputs
//! each: the worst difference was 1.9e-7.

use ml::Forest;
use serde_json::Value;

/// Both engines work in `f32`; the forest sums its leaf values in `f64` and rounds once.
/// The worst difference measured on 8 models was 1.9e-7.
const TOLERANCE: f32 = 1e-6;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn reference() -> Vec<Value> {
    String::from_utf8(fixture("forest_score_reference.jsonl"))
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect()
}

fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn the_forest_scores_like_onnxruntime_on_every_fixture_model() {
    let models = reference();
    assert!(!models.is_empty());
    for entry in &models {
        let name = entry["model"].as_str().unwrap();
        let bytes = fixture(name);
        assert_eq!(
            entry["sha256"].as_str().unwrap(),
            sha256_hex(&bytes),
            "{name} changed: regenerate the reference with tools/gen-forest-score-reference.py"
        );
        let forest = Forest::from_onnx_bytes(&bytes).unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(
            forest.can_score(),
            "{name}: the score head must be readable, or the agent cannot score this model"
        );
        let inputs = entry["inputs"].as_array().unwrap();
        let scores = entry["scores"].as_array().unwrap();
        assert_eq!(inputs.len(), scores.len());
        let mut worst = 0.0f32;
        for (input, want) in inputs.iter().zip(scores) {
            let x: Vec<f32> = input
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_f64().map_or(f32::NAN, |v| v as f32))
                .collect();
            let want = want.as_f64().unwrap() as f32;
            let got = forest.score(&x).unwrap();
            worst = worst.max((want - got).abs());
            assert!(
                (want - got).abs() <= TOLERANCE,
                "{name}: onnxruntime {want} vs forest {got} for {x:?}"
            );
        }
        eprintln!(
            "{name}: {} inputs, worst difference {worst:e}",
            inputs.len()
        );
    }
}

#[test]
fn every_fixture_model_has_a_reference() {
    let referenced: Vec<String> = reference()
        .iter()
        .map(|e| e["model"].as_str().unwrap().to_owned())
        .collect();
    let dir = format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR"));
    for entry in std::fs::read_dir(dir).unwrap() {
        let name = entry.unwrap().file_name().into_string().unwrap();
        if name.ends_with(".onnx") {
            assert!(
                referenced.contains(&name),
                "{name} has no reference in forest_score_reference.jsonl"
            );
        }
    }
}

#[test]
fn a_short_input_is_refused_not_scored() {
    let forest = Forest::from_onnx_bytes(&fixture("cmdline_scorer.onnx")).unwrap();
    let short = vec![0.0f32; forest.n_features() - 1];
    assert!(forest.score(&short).is_err());
}
