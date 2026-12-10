# ml

On-device machine learning for the agent: feature extraction from `schema` events and
Isolation Forest scoring, computed in Rust from the trees of the exported ONNX model.
The models are trained, calibrated and exported by
[synthaea-lab/ml](https://github.com/synthaea-lab/ml) and loaded from disk at start-up; a
missing or invalid model leaves the agent running without ML evidence.

| Tier | Scorer | Scores | Used by the agent |
| --- | --- | --- | --- |
| T0 | `CmdlineScorer` | one command line | not yet |
| T1 | `BehaviorScorer` | one process incarnation | not yet |
| T2 | `CorrelationScorer` | one process's correlator window, as evidence for the correlator's belief | yes, when a model is present |

Each score can carry a per-feature attribution. Tiers, features, attribution and the
degraded modes are documented in [docs/detection/ml.md](../../docs/detection/ml.md).

## Feature parity

Every feature extractor under [`src/features`](src/features.rs) mirrors a Python definition in
the training pipeline. A model scores correctly only if both sides build the same vector for
the same input, so each extractor is pinned by a golden fixture that both repositories test
against. Change a feature on both sides in step, and retrain the model.

`agent ml-features` ([`src/export.rs`](src/export.rs)) writes the `cmdline` and `correlation` vectors for the Python training, so those two no longer need a Python copy; see [docs/detection/ml.md](../../docs/detection/ml.md#export-for-training-agent-ml-features).

## Scoring without a runtime

The `.onnx` file is the exchange format with the training pipeline, and nothing executes it:
[`Forest`](src/forest/mod.rs) parses the trees and the constants of the score head out of the
file and [`Forest::score`](src/forest/mod.rs) walks them, so there is no ONNX Runtime to build,
link or ship. `tests/forest_score_parity.rs` pins that walk against onnxruntime (see the
test for how, and how to add a model to it).

## Testing

```sh
cargo test -p ml
```

The integration tests score the fixture models in [`tests/fixtures/`](tests/fixtures) and
compare features, scores and attributions with golden files produced by the Python pipeline.
The fixture models are trained on synthetic data: they prove that Rust and Python agree, not
how well a model detects. Some golden tests read fixtures from a checkout of
[synthaea-lab/ml](https://github.com/synthaea-lab/ml) next to this repository and skip
without it.
