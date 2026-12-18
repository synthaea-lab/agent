//! On-device behaviour scoring (T2): runs the correlation model (ONNX: an Isolation Forest
//! or an additive tree ensemble) over a pid's [`crate::features::correlation`] vector and
//! turns the anomaly score into a log-odds term for the correlator's Bayesian belief state.
//!
//! Distinct from [`super::CmdlineScorer`] (T0) in every axis that matters
//! (2026-08-27 decision, `docs/detection/correlation.md`):
//!
//! - **temporal** — a cmdline is ready the instant an `Exec` arrives; this vector
//!   only once the correlator window holds several events for the pid;
//! - **statistical** — counts and spans, not text shape, so a separate model;
//! - **output** — T0 alerts on its own budget; T2 has *no standalone threshold in
//!   v1*. [`CorrelationScorer::score`] produces a number, [`score_to_llr`] turns it
//!   into evidence, and the correlator fuses that evidence into
//!   `BeliefState::log_odds` alongside the hand-calibrated per-feature LLRs. The two
//!   scorers still alert independently (OR) — T2 just makes T1 quicker to believe.
//!
//! The correlator cannot call this crate (`ml` already depends on `correlator` for
//! [`EventBus`]; the reverse edge would be a cycle). The wiring is therefore
//! "compute here, inject there" (<https://github.com/synthaea-lab/ml/issues/3>, #345): `agent::DetectionSink` runs
//! [`CorrelationScorer::score`] against the engine's bus and hands the LLR back
//! through `CorrelationEngine::update_belief_with_ml` — see
//! `docs/detection/correlation.md`.

use event_window::EventBus;

use super::{LlrConfig, ModelMetadata, Score, ScorerError};
use crate::{
    bounds::{BoundsPolicy, FeatureBounds},
    features::{
        correlation::{self, FEATURE_NAMES},
        correlation_v2,
    },
    forest::Forest,
};

/// Index of `event_count` in [`FEATURE_NAMES`] and [`correlation_v2::FEATURE_NAMES`] — the
/// gate feature.
const EVENT_COUNT_IDX: usize = 7;

/// Below this many events in the window the vector is almost all zeros and carries
/// no signal — [`CorrelationScorer::score`] returns `None` rather than feed the model
/// a point it was told at training time to ignore (`train_correlation.py`,
/// `MIN_EVENT_COUNT_GATE`).
pub const MIN_EVENT_COUNT: f32 = 3.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CorrelationSchema {
    V1,
    V2,
}

/// Scores a pid's recent behaviour against one correlation model (Isolation Forest or
/// additive tree ensemble, v1 8-feature or v2 31-feature schema).
pub struct CorrelationScorer {
    forest: Forest,
    schema: CorrelationSchema,
    bounds: Option<FeatureBounds>,
    bounds_policy: BoundsPolicy,
    /// Conformal threshold: anomaly if score < threshold (issue #46).
    /// `None` for legacy models without calibration.
    threshold: Option<f32>,
    /// Shipped threshold captured at load time so hot-expiry or admin reset can restore it.
    default_threshold: Option<f32>,
    llr_config: LlrConfig,
}

impl CorrelationScorer {
    /// Loads a model from ONNX bytes with optional metadata (issue #46).
    ///
    /// See [`super::CmdlineScorer::from_onnx_bytes_with_metadata`] for metadata
    /// format and semantics.
    ///
    /// # Errors
    ///
    /// Returns [`ScorerError`] when the tree
    /// structure or the score head cannot be parsed, the model's feature arity does not match the
    /// correlation extractor (8 for v1, 31 for v2), or the metadata JSON is malformed.
    pub fn from_onnx_bytes_with_metadata(
        model: &[u8],
        metadata: Option<&[u8]>,
    ) -> Result<Self, ScorerError> {
        let forest = super::load_forest(model)?;

        let schema = match forest.n_features() {
            n if n == FEATURE_NAMES.len() => CorrelationSchema::V1,
            n if n == correlation_v2::FEATURE_COUNT => CorrelationSchema::V2,
            other => {
                return Err(ScorerError::FeatureArity {
                    model: other,
                    extractor: FEATURE_NAMES.len(),
                });
            }
        };

        let parsed = ModelMetadata::parse_optional_full(metadata)?;
        // Additive tree ensembles clamp finite out-of-range features by default so bursty
        // attacks are not silently dropped; legacy Isolation Forests keep Reject unless
        // metadata explicitly overrides it.
        let bounds_policy = parsed.bounds_policy.unwrap_or_else(|| {
            if forest.is_additive() {
                BoundsPolicy::Clamp
            } else {
                BoundsPolicy::Reject
            }
        });

        Ok(Self {
            forest,
            schema,
            bounds: parsed.bounds,
            bounds_policy,
            threshold: parsed.threshold,
            default_threshold: parsed.threshold,
            llr_config: parsed.llr_config,
        })
    }

    /// `true` when this scorer runs an additive tree ensemble (supervised GBM) rather than a
    /// legacy Isolation Forest.
    #[must_use]
    pub fn is_additive(&self) -> bool {
        self.forest.is_additive()
    }

    /// Active conformal decision threshold (scores strictly below this value are anomalous).
    #[must_use]
    pub fn threshold(&self) -> Option<f32> {
        self.threshold
    }

    /// Shipped conformal decision threshold loaded from `model_metadata.json`, if any.
    #[must_use]
    pub fn default_threshold(&self) -> Option<f32> {
        self.default_threshold
    }

    /// Updates the active conformal decision threshold in place (used for verified per-site
    /// threshold hot-reloads). Rejects non-finite values and leaves the threshold unchanged.
    pub fn set_threshold(&mut self, threshold: f32) -> bool {
        if !threshold.is_finite() {
            return false;
        }
        self.threshold = Some(threshold);
        true
    }

    /// Restores the active conformal decision threshold back to [`Self::default_threshold`].
    /// Returns `true` if the active threshold changed.
    pub fn reset_threshold_to_default(&mut self) -> bool {
        if self.threshold == self.default_threshold {
            return false;
        }
        self.threshold = self.default_threshold;
        true
    }

    /// The LLR mapping parameters active for this scorer (from `model_metadata.json`, or the
    /// conservative defaults).
    #[must_use]
    pub fn llr_config(&self) -> LlrConfig {
        self.llr_config
    }

    /// Maps an anomaly score produced by this scorer to a log-odds term using the model's
    /// calibrated [`LlrConfig`], centered at the active conformal threshold when present so
    /// evidence ramps continuously from `0.0` at `score == threshold` rather than jumping
    /// discontinuously whenever `threshold < 0`.
    #[must_use]
    pub fn score_to_llr_calibrated(&self, score: f32) -> f32 {
        let relative = match self.threshold {
            Some(t) => score - t,
            None => score,
        };
        self.llr_config.score_to_llr(relative)
    }

    /// Loads a model from ONNX bytes (legacy: no metadata).
    ///
    /// Equivalent to `from_onnx_bytes_with_metadata(model, None)`.
    ///
    /// # Errors
    ///
    /// Returns [`ScorerError`] when the tree
    /// structure or the score head cannot be parsed, or the model's feature arity does not match the
    /// correlation extractor.
    pub fn from_onnx_bytes(model: &[u8]) -> Result<Self, ScorerError> {
        Self::from_onnx_bytes_with_metadata(model, None)
    }

    fn run(&self, features: &[f32]) -> Result<f32, ScorerError> {
        Ok(self.forest.score(features)?)
    }

    fn extract(&self, bus: &EventBus, pid: u32, generation: Option<u64>) -> Vec<f32> {
        match self.schema {
            CorrelationSchema::V1 => correlation::extract_features(bus, pid, generation).to_vec(),
            CorrelationSchema::V2 => {
                correlation_v2::extract_features(bus, pid, generation).to_vec()
            }
        }
    }

    fn feature_names(&self) -> &[&'static str] {
        match self.schema {
            CorrelationSchema::V1 => &FEATURE_NAMES,
            CorrelationSchema::V2 => &correlation_v2::FEATURE_NAMES,
        }
    }

    /// Computes the raw correlation score for `pid` without applying the conformal threshold
    /// gate — returns `Ok(None)` only when the window holds fewer than [`MIN_EVENT_COUNT`]
    /// events. Used by the pipeline to collect benign site calibration samples alongside
    /// threshold-gated alerting.
    ///
    /// # Errors
    ///
    /// Returns [`ScorerError::FeatureOutOfBounds`] under `BoundsPolicy::Reject` or any
    /// underlying inference error.
    pub fn score_raw(
        &self,
        bus: &EventBus,
        pid: u32,
        generation: Option<u64>,
    ) -> Result<Option<f32>, ScorerError> {
        let mut features = self.extract(bus, pid, generation);
        if features[EVENT_COUNT_IDX] < MIN_EVENT_COUNT {
            return Ok(None);
        }

        // OOD validation / clamping (if bounds available)
        if let Some(ref bounds) = self.bounds {
            bounds.apply(self.bounds_policy, &mut features)?;
        }

        Ok(Some(self.run(&features)?))
    }

    /// The anomaly score of `pid`'s behaviour over the bus's current window, or
    /// `None` when the window holds fewer than [`MIN_EVENT_COUNT`] events for the pid
    /// (nothing to score yet), or when the score is at or above the conformal threshold
    /// (normal behaviour, FP budget enforcement).
    ///
    /// `IsolationForest.decision_function`: negative = anomalous, positive = normal.
    /// When a conformal threshold is available (issue #46), only scores below it
    /// (anomalous, meeting the FP budget) are returned; normal scores return `None`
    /// to avoid contributing to the belief state.
    ///
    /// # Errors
    ///
    /// Returns [`ScorerError::FeatureOutOfBounds`] if the feature vector falls
    /// outside training bounds (OOD detection, issue #46). Returns other
    /// [`ScorerError`] variants when ONNX inference fails or produces no score.
    pub fn score(
        &self,
        bus: &EventBus,
        pid: u32,
        generation: Option<u64>,
    ) -> Result<Option<f32>, ScorerError> {
        let Some(score) = self.score_raw(bus, pid, generation)? else {
            return Ok(None);
        };

        // Conformal threshold: anomaly if score < threshold (issue #46).
        // Normal scores (>= threshold) return None — they don't contribute to
        // the belief state, enforcing the FP budget.
        if let Some(threshold) = self.threshold
            && score >= threshold
        {
            return Ok(None);
        }

        Ok(Some(score))
    }

    /// The anomaly score plus its top-`k` feature attributions — for a pid whose
    /// belief crossed the alert threshold and is becoming a detection. `None` under
    /// the same gate as [`CorrelationScorer::score`].
    ///
    /// # Errors
    ///
    /// Returns [`ScorerError::FeatureOutOfBounds`] if the feature vector falls
    /// outside training bounds (OOD detection, issue #46). Returns other
    /// [`ScorerError`] variants when inference fails, produces no score, or the
    /// attribution walk finds the model inconsistent with its parsed structure.
    pub fn score_explained(
        &self,
        bus: &EventBus,
        pid: u32,
        generation: Option<u64>,
        k: usize,
    ) -> Result<Option<Score>, ScorerError> {
        let mut features = self.extract(bus, pid, generation);
        if features[EVENT_COUNT_IDX] < MIN_EVENT_COUNT {
            return Ok(None);
        }

        // OOD validation / clamping
        if let Some(ref bounds) = self.bounds {
            bounds.apply(self.bounds_policy, &mut features)?;
        }

        let value = self.run(&features)?;

        // Conformal threshold: anomaly if score < threshold (issue #46).
        if let Some(threshold) = self.threshold
            && value >= threshold
        {
            return Ok(None);
        }

        let attribution = self.forest.attribute(&features)?;
        let names = self.feature_names();
        Ok(Some(Score {
            value,
            attributions: crate::forest::top_attributions(&attribution, &features, names, k),
        }))
    }
}

// ── score → log-odds ─────────────────────────────────────────────────────────

/// Upper bound on the log-odds a single T2 update may add. T2 is a corroborating term, so
/// the cap is set from what it was measured to be worth (#465), not from what would look
/// big next to the hand-calibrated terms.
///
/// On a labelled corpus (Rocky 9 and Debian 12 benign captures, 28 256 processes; 60 Rocky
/// runs of the 20 lab scenarios, 1 203 processes) the model flagged 24 benign processes
/// and no malicious one: the best estimate of its likelihood ratio below the threshold is 0
/// and the 95% upper bound is about +1.0. The old `+3.0` was therefore not supported by the
/// data, and it was not harmless: a package manager (`dnf`, `pip`, `npm`, a Chromium
/// helper) reaches about +1.3 from the hand-calibrated terms alone, and a T2 term of
/// +1.06 to +1.16 on its first connections took it over `BAYES_THRESHOLD` (+2.0): 15 `BAYES`
/// alerts when three rounds of nine benign Rocky scenarios were replayed offline, none
/// without the model. `+0.5` keeps those at about 1.8: it can still tip a belief other
/// evidence has nearly raised, but not one that is merely busy.
///
/// The cap is a margin, not a guarantee: a benign process whose hand-calibrated evidence is
/// already within 0.5 of the threshold can still be tipped. Raise it only with a measured
/// separation between benign and malicious scores.
pub(super) const DEFAULT_LLR_MAX: f32 = 0.5;
const LLR_MAX: f32 = DEFAULT_LLR_MAX;
/// Lower bound. A confidently-normal window should pull the belief down, but a
/// behaviour model exonerates far more weakly than it accuses — hence the asymmetry, kept
/// at half the cap. The same corpus gives no support for more: the benign-heavy bin of
/// scores above `+0.1` has an empirical ratio of about -0.04. The shipped model returns no
/// score above its conformal threshold, so the floor only reaches a model without one.
pub(super) const DEFAULT_LLR_MIN: f32 = -0.25;
const LLR_MIN: f32 = DEFAULT_LLR_MIN;
/// Slope of the linear map from `decision_function` to log-odds. With the cap at `+0.5`
/// it only shapes the sliver between the conformal threshold (`-0.017` for the shipped
/// model) and the cap, reached at `-0.025`. The measurement behind #465 found no
/// score range where the model separates malicious from benign processes, so there is no
/// slope to calibrate until a corpus that does is available.
pub(super) const DEFAULT_LLR_GAIN: f32 = 20.0;
const GAIN: f32 = DEFAULT_LLR_GAIN;

/// Maps a [`CorrelationScorer::score`] value to the log-odds term the correlator adds
/// to `BeliefState::log_odds`.
///
/// `decision_function` is positive for normal points and negative for anomalies, so
/// the term is `-score * GAIN`, clamped to `[LLR_MIN, LLR_MAX]`. `score = 0` (the
/// model's own boundary) contributes nothing.
#[must_use]
pub fn score_to_llr(score: f32) -> f32 {
    (-score * GAIN).clamp(LLR_MIN, LLR_MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn llr_boundary_is_neutral() {
        assert_eq!(score_to_llr(0.0), 0.0);
    }

    #[test]
    fn llr_is_monotone_decreasing_in_score() {
        let xs = [-0.4, -0.2, -0.05, 0.0, 0.05, 0.2, 0.4];
        for w in xs.windows(2) {
            assert!(
                score_to_llr(w[0]) >= score_to_llr(w[1]),
                "score_to_llr must not increase as the score rises: {} -> {}",
                w[0],
                w[1],
            );
        }
    }

    #[test]
    fn llr_is_clamped_both_ways() {
        assert_eq!(score_to_llr(-10.0), LLR_MAX);
        assert_eq!(score_to_llr(10.0), LLR_MIN);
    }

    #[test]
    fn cap_keeps_a_busy_package_manager_under_the_bayes_threshold() {
        // #465: `dnf`, `pip`, `npm` reach ~1.3 log-odds from the hand-calibrated terms; the
        // alert threshold is 2.0 (`correlator::bayes::BAYES_THRESHOLD`, not importable here).
        const HAND_EVIDENCE_OF_A_PACKAGE_MANAGER: f32 = 1.3;
        const BAYES_THRESHOLD: f32 = 2.0;
        // Worst scores seen on those processes (-0.053/-0.058) and a far more anomalous one.
        for score in [-0.058, -0.2, -10.0] {
            assert!(
                HAND_EVIDENCE_OF_A_PACKAGE_MANAGER + score_to_llr(score) < BAYES_THRESHOLD,
                "score {score} must not tip a package manager over the alert threshold",
            );
        }
    }

    #[test]
    fn anomalous_side_outweighs_normal_side() {
        // Symmetric scores, asymmetric evidence: accusation is stronger than
        // exoneration.
        assert!(score_to_llr(-0.1).abs() > score_to_llr(0.1).abs());
    }
}
