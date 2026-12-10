//! `Forest::score` must reproduce the `scores` output of the ONNX graph.
//!
//! The agent used to execute every model through onnxruntime and now walks the trees
//! itself. This test pins the two against each other, on every model it can find, over
//! a few thousand inputs each: the fixtures, every `registry/*/*/model.onnx` of the
//! sibling `ml` checkout (skipped when absent), and the files of `$ML_PARITY_MODELS`
//! (a `:`-separated list, for a model not yet in a registry).
//!
//! The inputs are not drawn from a model's training range: each value is zero, a small
//! integer, a fraction, a large number, a negative number, or NaN, because a bad input
//! must score the same in both engines too. NaN takes the false branch in both (the
//! models set no `nodes_missing_value_tracks_true`).

use std::path::PathBuf;

use ml::Forest;
use ort::{
    environment::Environment,
    session::{Session, builder::SessionBuilder},
    value::Tensor,
};

/// Both engines work in `f32`; the forest sums its leaf values in `f64` and rounds once.
const TOLERANCE: f32 = 1e-6;
const INPUTS_PER_MODEL: usize = 4000;

fn fixtures() -> Vec<PathBuf> {
    let dir = PathBuf::from(format!("{}/tests/fixtures", env!("CARGO_MANIFEST_DIR")));
    let mut found: Vec<PathBuf> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().path())
        .filter(|p| p.extension().is_some_and(|e| e == "onnx"))
        .collect();
    found.sort();
    found
}

/// `<sibling ml>/registry/<model>/<version>/model.onnx`, when the checkout exists.
fn registry() -> Vec<PathBuf> {
    let Some(root) = siblings::path("ml", "registry") else {
        siblings::skip("ml", "registry");
        return Vec::new();
    };
    let mut found = Vec::new();
    for model in std::fs::read_dir(root).into_iter().flatten().flatten() {
        for version in std::fs::read_dir(model.path())
            .into_iter()
            .flatten()
            .flatten()
        {
            let file = version.path().join("model.onnx");
            if file.is_file() {
                found.push(file);
            }
        }
    }
    found.sort();
    found
}

fn extra() -> Vec<PathBuf> {
    std::env::var("ML_PARITY_MODELS")
        .map(|v| {
            v.split(':')
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .collect()
        })
        .unwrap_or_default()
}

fn session(model: &[u8]) -> Session {
    use std::sync::OnceLock;
    static ENV: OnceLock<Result<Environment, String>> = OnceLock::new();
    let env = ENV
        .get_or_init(|| ort::init().build().map_err(|e| e.to_string()))
        .as_ref()
        .expect("onnxruntime environment");
    let mut builder: SessionBuilder = Session::builder(env).expect("session builder");
    builder
        .commit_from_memory(model)
        .expect("onnxruntime loads the model")
}

fn ort_score(session: &mut Session, x: &[f32]) -> f32 {
    let input = Tensor::from_array(([1i64, x.len() as i64], x.to_vec())).unwrap();
    let outputs = session.run(ort::inputs!["X" => input]).unwrap();
    let (_shape, scores) = outputs["scores"].try_extract_tensor::<f32>().unwrap();
    scores[0]
}

/// A small deterministic generator (xorshift64*), so a failure reproduces.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_F491_4F6C_DD1D)
    }

    fn value(&mut self) -> f32 {
        let r = self.next();
        let unit = (r >> 40) as f32 / (1u64 << 24) as f32;
        match r % 8 {
            0 => 0.0,
            1 | 2 => (r >> 8) as f32 % 16.0,
            3 => unit,
            4 => unit * 100.0,
            5 => unit * 1.0e6,
            6 => -unit * 10.0,
            _ => f32::NAN,
        }
    }
}

fn check(path: &PathBuf) {
    let bytes = std::fs::read(path).unwrap();
    let forest = Forest::from_onnx_bytes(&bytes).unwrap_or_else(|e| panic!("{path:?}: {e}"));
    assert!(
        forest.can_score(),
        "{path:?}: the score head must be readable, or the agent cannot score this model"
    );
    let mut session = session(&bytes);
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15 ^ bytes.len() as u64);
    let mut worst = 0.0f32;
    for _ in 0..INPUTS_PER_MODEL {
        let x: Vec<f32> = (0..forest.n_features()).map(|_| rng.value()).collect();
        let want = ort_score(&mut session, &x);
        let got = forest.score(&x).unwrap();
        worst = worst.max((want - got).abs());
        assert!(
            (want - got).abs() <= TOLERANCE,
            "{path:?}: onnxruntime {want} vs forest {got} for {x:?}"
        );
    }
    eprintln!("{path:?}: {INPUTS_PER_MODEL} inputs, worst difference {worst:e}");
}

#[test]
fn the_forest_scores_like_onnxruntime_on_every_model() {
    let models: Vec<PathBuf> = fixtures()
        .into_iter()
        .chain(registry())
        .chain(extra())
        .collect();
    assert!(!models.is_empty());
    for model in &models {
        check(model);
    }
}

#[test]
fn a_short_input_is_refused_not_scored() {
    let bytes = std::fs::read(&fixtures()[0]).unwrap();
    let forest = Forest::from_onnx_bytes(&bytes).unwrap();
    let short = vec![0.0f32; forest.n_features() - 1];
    assert!(forest.score(&short).is_err());
}
