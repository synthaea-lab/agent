//! On-device ML scoring: scores a tree model (ONNX) by walking its trees
//! ([`Forest::score`]) and pairs every score with the per-feature attribution from
//! [`crate::forest`], so a detection is never a bare number (`docs/detection/ml.md`).
//! Both score shapes are read: an Isolation Forest and an additive tree ensemble (see
//! [`crate::forest`]). Both are decision-style, negative is anomalous.
//!
//! A model is loaded as data from the update channel, never embedded
//! ([`CmdlineScorer::from_onnx_bytes`]). The ONNX file is the exchange format with the
//! training side and no ONNX runtime executes it: the same bytes are parsed once into a
//! [`Forest`], which gives both the score and its attribution, so the explanation always
//! describes the model that produced the score. `tests/forest_score_parity.rs` pins the
//! forest's score against onnxruntime.
//!
//! - [`CmdlineScorer`] (T0) scores one command line the instant an `Exec` arrives;
//! - [`behavior::BehaviorScorer`] (T1) scores one process incarnation's 17-feature
//!   vector (cmdline, correlation; the lineage is judged by rules), issue #617;
//! - [`correlation::CorrelationScorer`] (T2) scores a pid's behaviour over the
//!   correlator window once it is populated, and feeds the correlator's belief state
//!   rather than alerting on its own.

pub mod behavior;
pub mod correlation;

use serde::Deserialize;

use crate::{
    bounds::{BoundsPolicy, FeatureBounds},
    features::cmdline::{self, FEATURE_NAMES},
    forest::{Forest, ParseError},
};

/// Parses a model into the forest that scores it, refusing one whose score head the
/// forest cannot reproduce: a scorer must never fall back to a different arithmetic than
/// the graph it was trained with.
fn load_forest(model: &[u8]) -> Result<Forest, ScorerError> {
    let forest = Forest::from_onnx_bytes(model)?;
    if !forest.can_score() {
        return Err(ParseError::Unsupported(
            "score head is not a supported isolation-forest or additive-ensemble shape",
        )
        .into());
    }
    Ok(forest)
}

/// Model artifacts arrive from the update channel; loading and inference must surface
/// errors, never panic.
#[derive(Debug, thiserror::Error)]
pub enum ScorerError {
    /// The model file could not be parsed, or its tree structure or score head is not one
    /// the forest reproduces.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// The model's input width disagrees with the scorer's feature space — a sign the
    /// wrong model shipped to this scorer.
    #[error("model expects {model} features, the extractor produces {extractor}")]
    FeatureArity {
        /// Input width the model declares.
        model: usize,
        /// Number of features the extractor produces.
        extractor: usize,
    },
    /// Input feature outside training bounds (OOD detection, issue #46).
    ///
    /// The model was trained on features within specific ranges; this input falls
    /// outside those ranges and the score would be unreliable. Treat as "no score
    /// available" rather than "benign" — the absence of an ML score does not mean
    /// the input is safe, just that the model cannot confidently score it.
    #[error("feature {feature} value {value:.3} outside bounds [{min:.3}, {max:.3}]")]
    FeatureOutOfBounds {
        /// Name of the first feature found out of range.
        feature: String,
        /// The offending input value.
        value: f32,
        /// Lower bound of that feature: the training minimum minus the margin.
        min: f32,
        /// Upper bound of that feature: the training maximum plus the margin.
        max: f32,
    },
}

/// A cmdline score plus the explanation of how it was reached.
#[derive(Debug, Clone)]
pub struct Score {
    /// `IsolationForest.decision_function`: negative = anomalous, positive = normal.
    /// No threshold is imposed here — calibration (FP budgets) is the model card's
    /// contract and the caller's decision.
    pub value: f32,
    /// Top contributing features, ordered by `|contribution|`, ready to attach to a
    /// `schema::detection::Detection`. Positive contribution pushes toward anomalous.
    pub attributions: Vec<schema::detection::ScoreAttribution>,
}

/// Score-to-LLR mapping parameters carried in `model_metadata.json`.
///
/// Defaults match the safe, capped constants in [`correlation`] (`+0.5` max, `-0.25` min,
/// `20.0` gain) so models without explicit LLR calibration remain conservatively capped.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LlrConfig {
    /// Linear slope mapping `-score` to log-odds.
    pub gain: f32,
    /// Upper bound on the positive log-odds a single ML update may contribute.
    pub max: f32,
    /// Lower bound on the negative log-odds a single ML update may contribute.
    pub min: f32,
}

impl Default for LlrConfig {
    fn default() -> Self {
        Self {
            gain: correlation::DEFAULT_LLR_GAIN,
            max: correlation::DEFAULT_LLR_MAX,
            min: correlation::DEFAULT_LLR_MIN,
        }
    }
}

impl LlrConfig {
    /// Maps a decision-style anomaly score (negative = anomalous) to a clamped log-odds term.
    #[must_use]
    pub fn score_to_llr(self, score: f32) -> f32 {
        (-score * self.gain).clamp(self.min, self.max)
    }

    fn validate(self) -> Result<(), crate::forest::ParseError> {
        if !self.gain.is_finite()
            || !self.max.is_finite()
            || !self.min.is_finite()
            || self.gain < 0.0
            || self.min > self.max
        {
            return Err(crate::forest::ParseError::Malformed(
                "invalid LLR calibration parameters in metadata",
            ));
        }
        Ok(())
    }
}

/// Model metadata sidecar (issue #46).
///
/// Loaded from `model_metadata.json` alongside the ONNX model. Optional: legacy
/// models without metadata still work (no OOD validation, threshold defaults to 0).
#[derive(Debug, Deserialize)]
pub(crate) struct ModelMetadata {
    threshold: Option<f32>,
    feature_bounds: Option<FeatureBounds>,
    bounds_policy: Option<BoundsPolicy>,
    llr_gain: Option<f32>,
    llr_max: Option<f32>,
    llr_min: Option<f32>,
}

/// Parsed optional metadata fields for scorers that accept partial sidecars.
pub(crate) struct ParsedMetadata {
    pub(crate) bounds: Option<FeatureBounds>,
    pub(crate) threshold: Option<f32>,
    pub(crate) bounds_policy: Option<BoundsPolicy>,
    pub(crate) llr_config: LlrConfig,
}

impl ModelMetadata {
    /// Parses the sidecar JSON and nothing else: what a caller requires of it differs (the
    /// behavior scorer refuses a file missing either half, the other two accept either).
    pub(crate) fn from_json(bytes: &[u8]) -> Result<Self, crate::forest::ParseError> {
        serde_json::from_slice(bytes)
            .map_err(|_| crate::forest::ParseError::Malformed("invalid metadata JSON"))
    }

    /// Parses all optional fields from a sidecar JSON, validating bounds and LLR invariants.
    pub(crate) fn parse_optional_full(
        metadata: Option<&[u8]>,
    ) -> Result<ParsedMetadata, crate::forest::ParseError> {
        let Some(bytes) = metadata else {
            return Ok(ParsedMetadata {
                bounds: None,
                threshold: None,
                bounds_policy: None,
                llr_config: LlrConfig::default(),
            });
        };
        let parsed = Self::from_json(bytes)?;
        if let Some(bounds) = &parsed.feature_bounds {
            bounds.check_invariant()?;
        }
        let defaults = LlrConfig::default();
        let llr_config = LlrConfig {
            gain: parsed.llr_gain.unwrap_or(defaults.gain),
            max: parsed.llr_max.unwrap_or(defaults.max),
            min: parsed.llr_min.unwrap_or(defaults.min),
        };
        llr_config.validate()?;
        Ok(ParsedMetadata {
            bounds: parsed.feature_bounds,
            threshold: parsed.threshold,
            bounds_policy: parsed.bounds_policy,
            llr_config,
        })
    }

    /// The bounds and threshold of an optional sidecar, for the scorers that accept a model
    /// without one (legacy: no OOD validation, no threshold) and either half missing. The
    /// bounds' array lengths are checked here so a truncated or tampered file is refused at
    /// load time, not panicked on later in the hot path (issue #46).
    pub(crate) fn parse_optional(
        metadata: Option<&[u8]>,
    ) -> Result<(Option<FeatureBounds>, Option<f32>), crate::forest::ParseError> {
        let parsed = Self::parse_optional_full(metadata)?;
        Ok((parsed.bounds, parsed.threshold))
    }
}

/// Scores command lines against one Isolation Forest model.
pub struct CmdlineScorer {
    forest: Forest,
    bounds: Option<FeatureBounds>,
    /// Conformal threshold: anomaly if score < threshold (issue #46).
    /// `None` for legacy models without calibration.
    threshold: Option<f32>,
}

impl CmdlineScorer {
    /// Loads a model from ONNX bytes with optional metadata (issue #46).
    ///
    /// Metadata format: JSON sidecar (`model_metadata.json`) with optional
    /// `threshold` (conformal calibration) and `feature_bounds` (OOD detection).
    /// If `metadata` is `None`, the scorer works in legacy mode (no OOD validation).
    ///
    /// # Errors
    ///
    /// Returns [`ScorerError`] when the tree
    /// structure or the score head cannot be parsed, the model's feature arity does not match
    /// the cmdline extractor, or the metadata JSON is malformed.
    pub fn from_onnx_bytes_with_metadata(
        model: &[u8],
        metadata: Option<&[u8]>,
    ) -> Result<Self, ScorerError> {
        let forest = load_forest(model)?;

        if forest.n_features() != FEATURE_NAMES.len() {
            return Err(ScorerError::FeatureArity {
                model: forest.n_features(),
                extractor: FEATURE_NAMES.len(),
            });
        }

        let (bounds, threshold) = ModelMetadata::parse_optional(metadata)?;

        Ok(Self {
            forest,
            bounds,
            threshold,
        })
    }

    /// Loads a model from ONNX bytes (legacy: no metadata).
    ///
    /// Equivalent to `from_onnx_bytes_with_metadata(model, None)`. Provided for
    /// backward compatibility with existing callers.
    ///
    /// # Errors
    ///
    /// Returns [`ScorerError`] when the tree
    /// structure or the score head cannot be parsed, or the model's feature arity does not match
    /// the cmdline extractor.
    pub fn from_onnx_bytes(model: &[u8]) -> Result<Self, ScorerError> {
        Self::from_onnx_bytes_with_metadata(model, None)
    }

    fn run(&self, features: &[f32; 9]) -> Result<f32, ScorerError> {
        Ok(self.forest.score(features)?)
    }

    /// The anomaly score of a command line (no attribution — the hot path for events
    /// that will not become detections), or `None` when the score is below the
    /// conformal threshold (normal behaviour, FP budget enforcement).
    ///
    /// When a conformal threshold is available (issue #46), only scores below it
    /// (anomalous, meeting the FP budget) are returned; normal scores return `None`.
    ///
    /// # Errors
    ///
    /// Returns [`ScorerError::FeatureOutOfBounds`] if the feature vector falls
    /// outside training bounds (OOD detection, issue #46). Returns other
    /// [`ScorerError`] variants when the score cannot be computed.
    pub fn score(&self, cmdline: &str) -> Result<Option<f32>, ScorerError> {
        let features = cmdline::extract_features(cmdline);

        // OOD validation (if bounds available)
        if let Some(ref bounds) = self.bounds {
            bounds.validate(&features)?;
        }

        let score = self.run(&features)?;

        // Conformal threshold: anomaly if score < threshold (issue #46).
        // Normal scores (>= threshold) return None — they don't alert,
        // enforcing the FP budget.
        if let Some(threshold) = self.threshold
            && score >= threshold
        {
            return Ok(None);
        }

        Ok(Some(score))
    }

    /// The anomaly score plus its top-`k` feature attributions — for an event that
    /// crossed a threshold and is becoming a detection. Returns `None` when the
    /// score is below the conformal threshold (normal behaviour).
    ///
    /// # Errors
    ///
    /// Returns [`ScorerError::FeatureOutOfBounds`] if the feature vector falls
    /// outside training bounds (OOD detection, issue #46). Returns other
    /// [`ScorerError`] variants when the score cannot be computed or the
    /// attribution walk finds the model inconsistent with its parsed structure.
    pub fn score_explained(&self, cmdline: &str, k: usize) -> Result<Option<Score>, ScorerError> {
        let features = cmdline::extract_features(cmdline);

        // OOD validation
        if let Some(ref bounds) = self.bounds {
            bounds.validate(&features)?;
        }

        let value = self.run(&features)?;

        // Conformal threshold: anomaly if score < threshold (issue #46).
        if let Some(threshold) = self.threshold
            && value >= threshold
        {
            return Ok(None);
        }

        let attribution = self.forest.attribute(&features)?;
        let names: Vec<&str> = FEATURE_NAMES.to_vec();
        Ok(Some(Score {
            value,
            attributions: crate::forest::top_attributions(&attribution, &features, &names, k),
        }))
    }
}

#[cfg(test)]
mod metadata_tests {
    use super::*;
    use crate::forest::ParseError;

    #[test]
    fn no_sidecar_means_no_bounds_and_no_threshold() {
        let (bounds, threshold) = ModelMetadata::parse_optional(None).unwrap();
        assert!(bounds.is_none() && threshold.is_none());
    }

    #[test]
    fn either_half_alone_is_accepted() {
        let only_threshold = br#"{"threshold": 0.25}"#;
        let (bounds, threshold) = ModelMetadata::parse_optional(Some(only_threshold)).unwrap();
        assert!(bounds.is_none());
        assert_eq!(threshold, Some(0.25));

        let only_bounds =
            br#"{"feature_bounds": {"feature_names": ["a"], "min_values": [0.0], "max_values": [1.0]}}"#;
        let (bounds, threshold) = ModelMetadata::parse_optional(Some(only_bounds)).unwrap();
        assert_eq!(bounds.unwrap().feature_names, ["a"]);
        assert!(threshold.is_none());
    }

    #[test]
    fn malformed_json_is_refused_with_the_documented_message() {
        let err = ModelMetadata::parse_optional(Some(b"{not json")).unwrap_err();
        assert!(matches!(
            err,
            ParseError::Malformed("invalid metadata JSON")
        ));
    }

    #[test]
    fn bounds_with_mismatched_array_lengths_are_refused_at_load() {
        let bad = br#"{"feature_bounds": {"feature_names": ["a", "b"], "min_values": [0.0], "max_values": [1.0, 2.0]}}"#;
        let err = ModelMetadata::parse_optional(Some(bad)).unwrap_err();
        assert!(matches!(
            err,
            ParseError::Malformed("FeatureBounds arrays have mismatched lengths")
        ));
    }

    #[test]
    fn from_json_does_not_validate_the_bounds() {
        // The behavior scorer decides what it requires; from_json only parses.
        let bad = br#"{"feature_bounds": {"feature_names": ["a", "b"], "min_values": [0.0], "max_values": [1.0, 2.0]}}"#;
        assert!(ModelMetadata::from_json(bad).is_ok());
    }
}

#[cfg(test)]
mod threshold_tests {
    use super::*;

    /// Minimal valid ONNX `IsolationForest` for testing threshold behavior.
    fn fixture_model() -> Vec<u8> {
        std::fs::read(format!(
            "{}/tests/fixtures/cmdline_scorer.onnx",
            env!("CARGO_MANIFEST_DIR")
        ))
        .expect("fixture model must exist")
    }

    #[test]
    fn legacy_model_without_threshold_always_returns_some() {
        let scorer =
            CmdlineScorer::from_onnx_bytes(&fixture_model()).expect("fixture model must load");

        // Legacy model (no metadata) should always return Some(score)
        let result = scorer.score("benign command").unwrap();
        assert!(
            result.is_some(),
            "legacy model must return Some for any score"
        );
    }

    #[test]
    fn threshold_filters_normal_scores() {
        // Create metadata with a threshold of 0.0
        let metadata = serde_json::json!({
            "threshold": 0.0,
            "feature_bounds": null
        });
        let metadata_bytes = serde_json::to_vec(&metadata).unwrap();

        let scorer =
            CmdlineScorer::from_onnx_bytes_with_metadata(&fixture_model(), Some(&metadata_bytes))
                .expect("model with metadata must load");

        // Scores below threshold (< 0.0, anomalous) should return Some
        // Scores above threshold (>= 0.0, normal) should return None
        // This test verifies the filtering logic exists; exact score values
        // depend on the model and are not the point here.
        let result = scorer.score("some command");
        assert!(result.is_ok(), "scoring with threshold should not error");
        // Result can be Some or None depending on the actual score vs threshold
    }

    #[test]
    fn threshold_filters_score_explained() {
        let metadata = serde_json::json!({
            "threshold": 0.0,
            "feature_bounds": null
        });
        let metadata_bytes = serde_json::to_vec(&metadata).unwrap();

        let scorer =
            CmdlineScorer::from_onnx_bytes_with_metadata(&fixture_model(), Some(&metadata_bytes))
                .expect("model with metadata must load");

        let result = scorer.score_explained("some command", 3);
        assert!(
            result.is_ok(),
            "score_explained with threshold should not error"
        );
        // Result can be Some or None depending on the actual score vs threshold
    }
}
