//! # ml
//!
//! On-device ML scoring. Extracts feature vectors from events and correlation state, and
//! scores them with Isolation Forest models trained by the `ml/` Python pipeline and
//! exported as ONNX. The agent walks the trees itself ([`Forest::score`]); no ONNX runtime
//! is linked. Models are loaded from the update channel, never embedded. Must be bounded in CPU and memory — inference
//! happens on the endpoint.
//!
//! - [`features`] — the feature extractors, each a Rust/Python parity seam pinned by a
//!   shared golden fixture;
//! - [`forest`] — tree structure parsed back out of the ONNX model, for per-feature
//!   attribution (the explanation side of "never a bare score", `docs/detection/ml.md`);
//! - [`export`] — the extractors behind `agent ml-features`, which the Python training calls
//!   instead of keeping its own copy;
//! - [`bounds`] — out-of-distribution detection (issue #46);
//! - [`scorer`] — [`CmdlineScorer`] (T0), [`BehaviorScorer`] (T1) and [`CorrelationScorer`] (T2), which run a
//!   model with [`Forest::score`] and pair each score with its attribution.

mod proto;

pub mod bounds;
pub mod export;
pub mod features;
pub mod forest;
pub mod scorer;

pub use bounds::{BoundsPolicy, FeatureBounds};
pub use forest::{Attribution, Forest, ParseError, top_attributions};
pub use scorer::{
    CmdlineScorer, LlrConfig, Score, ScorerError,
    behavior::BehaviorScorer,
    correlation::{CorrelationScorer, MIN_EVENT_COUNT, score_to_llr},
};
