//! The additive head (one `TreeEnsembleRegressor` with a `SUM` aggregate whose output is
//! `scores`, `scores = base value + sum of leaf weights`) must score like onnxruntime and
//! attribute with the score as its depth.
//!
//! `fixtures/additive_gbm_tiny.onnx` is a two-tree, depth-two, 8-feature gradient-boosted
//! model. `fixtures/additive_gbm_tiny_expected.json` holds six inputs and the scores
//! onnxruntime gave them. `forest_score_parity.rs` checks the same model against 300 more
//! inputs in `fixtures/forest_score_reference.jsonl`.

use ml::{Forest, ParseError};
use serde_json::Value;

fn fixture(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/tests/fixtures/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// `(input, onnxruntime score)` pairs from the expected-output fixture.
fn rows() -> Vec<(Vec<f32>, f32)> {
    let expected: Value =
        serde_json::from_slice(&fixture("additive_gbm_tiny_expected.json")).unwrap();
    let inputs = expected["inputs"].as_array().unwrap();
    let scores = expected["scores"].as_array().unwrap();
    assert_eq!(inputs.len(), scores.len());
    inputs
        .iter()
        .zip(scores)
        .map(|(input, want)| {
            let x = input
                .as_array()
                .unwrap()
                .iter()
                .map(|v| v.as_f64().unwrap() as f32)
                .collect();
            (x, want.as_f64().unwrap() as f32)
        })
        .collect()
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
fn the_additive_forest_scores_like_onnxruntime_on_the_fixture() {
    let forest = Forest::from_onnx_bytes(&fixture("additive_gbm_tiny.onnx")).unwrap();
    assert!(forest.can_score());
    assert_eq!(forest.n_trees(), 2);
    // The width is the declared 8, although no split reads the last column.
    assert_eq!(forest.n_features(), 8);
    for (x, want) in rows() {
        let got = forest.score(&x).unwrap();
        assert!(
            (got - want).abs() <= 1e-5,
            "onnxruntime {want} vs forest {got} for {x:?}"
        );
    }
}

#[test]
fn the_additive_attribution_telescopes_to_the_score_gap() {
    let forest = Forest::from_onnx_bytes(&fixture("additive_gbm_tiny.onnx")).unwrap();
    let mut baseline = None;
    for (x, want) in rows() {
        let attribution = forest.attribute(&x).unwrap();
        assert_eq!(attribution.contributions.len(), 8);
        // The depth of an additive attribution is the score itself.
        assert!(
            (attribution.depth - f64::from(want)).abs() <= 1e-6,
            "depth {} vs score {want} for {x:?}",
            attribution.depth
        );
        let sum: f64 = attribution.contributions.iter().sum();
        assert!(
            (sum - (attribution.expected_depth - attribution.depth)).abs() <= 1e-6,
            "contributions sum to {sum}, expected {} for {x:?}",
            attribution.expected_depth - attribution.depth
        );
        // The baseline depends on the model, not on the input.
        let base = *baseline.get_or_insert(attribution.expected_depth);
        assert_eq!(attribution.expected_depth, base);
        // No tree splits on columns 1-4, 6 and 7, so they carry no contribution.
        for j in [1, 2, 3, 4, 6, 7] {
            assert_eq!(attribution.contributions[j], 0.0, "column {j}");
        }
    }
}

#[test]
fn an_additive_model_splitting_past_its_declared_width_is_refused() {
    // Declared as 5 columns, but the trees split on column 5.
    let narrow = with_input_width(&fixture("additive_gbm_tiny.onnx"), 5);
    assert!(matches!(
        Forest::from_onnx_bytes(&narrow),
        Err(ParseError::Inconsistent(_))
    ));
}
