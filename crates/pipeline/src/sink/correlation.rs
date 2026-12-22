//! Cross-event correlation in the detection sink: the correlator call for every event, the
//! ML correlation scorer that feeds its belief, the one-second clock that expires its
//! windows, and how its alerts become findings. The engine is described in
//! `docs/correlation.md`, the scorer in `docs/detection/ml.md`.

use std::{
    io,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};

use schema::Event;
use workers::sync::LockExt as _;

use super::{
    DetectionSink, content::Load, entity_key, recording::Finding, response::crosses_kill_gate,
};

/// Active ML correlation scorer bundled with the `(model_family, model_version)` loaded from disk.
pub(super) struct LoadedMlScorer {
    pub(super) family: &'static str,
    pub(super) version: &'static str,
    pub(super) scorer: ml::CorrelationScorer,
}

/// Why the ML correlation scorer could not be loaded.
#[derive(Debug, thiserror::Error)]
pub(super) enum ScorerLoadError {
    /// `model.onnx` is missing or unreadable.
    #[error("cannot read the model: {0}")]
    ReadModel(#[from] io::Error),
    /// The model was read but the scorer rejected it.
    #[error(transparent)]
    Scorer(#[from] ml::ScorerError),
}

/// The `case_id` of a correlator finding: `{ppid}:{comm}`, with `@{generation}` of the
/// parent appended when it is known, so two incarnations of a recycled parent pid do not
/// share one case. The server treats it as an opaque string.
pub(crate) fn correlator_case_id(entity: &verdict::EntityKey) -> String {
    match entity.parent_generation {
        Some(generation) => format!("{}:{}@{generation}", entity.ppid, entity.comm),
        None => format!("{}:{}", entity.ppid, entity.comm),
    }
}

/// Where the agent looks for ML model families first: under the state directory,
/// like the content and the updater's files, not the process's working directory
/// (#559). Lab runs and source checkouts keep working through the relative
/// `ml/registry` fallback in [`load_correlation_scorer`].
#[must_use]
pub fn model_root(state_dir: &Path) -> PathBuf {
    state_dir.join("ml").join("registry")
}

/// The version directory of `(family, version)` under the first of `roots` that holds a
/// `model.onnx`. When none does, the first root's directory: it is the one the
/// "scorer unavailable" warning should name, where an operator would put the model.
pub(super) fn locate_model_dir(roots: &[&Path], family: &str, version: &str) -> PathBuf {
    let dirs: Vec<PathBuf> = roots
        .iter()
        .map(|root| root.join(family).join(version))
        .collect();
    dirs.iter()
        .find(|dir| dir.join("model.onnx").is_file())
        .unwrap_or(&dirs[0])
        .clone()
}

/// Resolves the directory containing `model.onnx`, checking `(family, version)` candidates
/// in preference order across `roots` and returning the first match. When none exists,
/// returns the first candidate's expected path under `roots[0]` for diagnostics.
pub(super) fn locate_model_dir_candidates<'a>(
    roots: &[&Path],
    candidates: &[(&'a str, &'a str)],
) -> (&'a str, &'a str, PathBuf) {
    let (first_family, first_version) = candidates[0];
    let first_dir = locate_model_dir(roots, first_family, first_version);
    if first_dir.join("model.onnx").is_file() {
        return (first_family, first_version, first_dir);
    }
    for &(family, version) in &candidates[1..] {
        let dir = locate_model_dir(roots, family, version);
        if dir.join("model.onnx").is_file() {
            return (family, version, dir);
        }
    }
    (first_family, first_version, first_dir)
}

/// Loads the ML correlation scorer of this platform for `reload_content`, distinguishing
/// an absent registry (`Load::Absent`) from a broken model (`Load::Failed`) so a live
/// reload never tears down a working scorer on a corrupt file.
pub(super) fn reload_correlation_scorer(model_root: &Path) -> Load<LoadedMlScorer> {
    let (family, version, model_dir) = locate_model_dir_candidates(
        &[model_root, Path::new("ml/registry")],
        crate::host::MODEL_CANDIDATES,
    );
    if !model_dir.join("model.onnx").is_file() {
        return Load::Absent;
    }
    match try_load_scorer(&model_dir) {
        Ok(scorer) => {
            tracing::info!(
                model_family = family,
                model_version = version,
                model_dir = %model_dir.display(),
                "ML correlation scorer loaded"
            );
            Load::Loaded(LoadedMlScorer {
                family,
                version,
                scorer,
            })
        }
        Err(e) => {
            tracing::warn!(
                model_family = family,
                model_version = version,
                model_dir = %model_dir.display(),
                error = %e,
                "ML correlation scorer unavailable — agent works without ML"
            );
            Load::Failed
        }
    }
}

/// The ML correlation scorer of this platform and the `(family, version)` that was actually
/// loaded, or `None` (logged) when it cannot be loaded: the agent then runs on the
/// hand-calibrated features alone. Where it looks and why: `docs/detection/ml.md`, "Loading
/// and degraded mode".
pub(super) fn load_correlation_scorer(model_root: &Path) -> Option<LoadedMlScorer> {
    match reload_correlation_scorer(model_root) {
        Load::Loaded(loaded) => Some(loaded),
        Load::Absent => {
            let (family, version, model_dir) = locate_model_dir_candidates(
                &[model_root, Path::new("ml/registry")],
                crate::host::MODEL_CANDIDATES,
            );
            tracing::warn!(
                model_family = family,
                model_version = version,
                model_dir = %model_dir.display(),
                "ML correlation scorer unavailable (model.onnx not found) — agent works without ML"
            );
            None
        }
        Load::Failed => None,
    }
}

/// Loads `model.onnx` from `model_dir`, with the `model_metadata.json` next to it when
/// there is one (it is optional).
pub(super) fn try_load_scorer(model_dir: &Path) -> Result<ml::CorrelationScorer, ScorerLoadError> {
    let model_bytes = std::fs::read(model_dir.join("model.onnx"))?;
    let meta_bytes = std::fs::read(model_dir.join("model_metadata.json")).ok();
    Ok(ml::CorrelationScorer::from_onnx_bytes_with_metadata(
        &model_bytes,
        meta_bytes.as_deref(),
    )?)
}

/// A score the correlation model gave under its threshold, and the log-odds it becomes.
#[derive(Debug, Clone, Copy)]
struct MlEvidence {
    score: f32,
    llr: f32,
}

/// Evaluates the correlation scorer's raw score for `pid` over the correlator window,
/// logging OOD rejections and errors while failing open.
fn ml_raw_score(
    scorer: &ml::CorrelationScorer,
    engine: &correlator::CorrelationEngine,
    pid: u32,
    generation: Option<u64>,
) -> Option<f32> {
    match scorer.score_raw(engine.bus(), pid, generation) {
        Ok(score) => score,
        Err(ml::ScorerError::FeatureOutOfBounds {
            feature,
            value,
            min,
            max,
        }) => {
            tracing::warn!(
                pid = pid,
                feature = feature,
                value = value,
                min = min,
                max = max,
                "ML scorer OOD rejection"
            );
            None
        }
        Err(e) => {
            tracing::error!(pid = pid, error = %e, "ML scorer error");
            None
        }
    }
}

impl DetectionSink {
    /// Returns `true` when an ML correlation scorer is loaded on this sink.
    #[must_use]
    pub fn has_ml_scorer(&self) -> bool {
        self.ml_scorer.lock_recovering().is_some()
    }

    /// Returns the model family name actually loaded on this sink (e.g.
    /// `"correlation-gbm-linux"` or `"correlation-iforest-linux"` when falling back),
    /// or `None` when no ML correlation scorer is loaded.
    #[must_use]
    pub fn ml_model_family(&self) -> Option<&'static str> {
        self.ml_model_identity().map(|(family, _)| family)
    }

    /// Returns the `(model_family, model_version)` actually loaded on this sink,
    /// or `None` when no ML correlation scorer is loaded.
    #[must_use]
    pub fn ml_model_identity(&self) -> Option<(&'static str, &'static str)> {
        self.ml_scorer
            .lock_recovering()
            .as_ref()
            .map(|loaded| (loaded.family, loaded.version))
    }

    /// Hot-reloads the active ML correlation scorer's conformal decision threshold from a
    /// verified per-site calibration manifest. Returns `true` if updated.
    pub fn apply_ml_site_threshold(&self, threshold: f32) -> bool {
        let mut guard = self.ml_scorer.lock_recovering();
        let Some(loaded) = guard.as_mut() else {
            return false;
        };
        let previous = loaded.scorer.threshold();
        if !loaded.scorer.set_threshold(threshold) {
            return false;
        }
        tracing::info!(
            previous_threshold = ?previous,
            new_threshold = threshold,
            "ML correlation scorer threshold hot-reloaded"
        );
        true
    }

    /// Hot-reloads the active ML correlation scorer's threshold only if the currently loaded
    /// scorer still matches `(expected_family, expected_version)`, preventing a racing
    /// `reload_content` from receiving a threshold calibrated for a different model version.
    pub fn apply_ml_site_threshold_for(
        &self,
        expected_family: &str,
        expected_version: &str,
        threshold: f32,
    ) -> bool {
        let mut guard = self.ml_scorer.lock_recovering();
        let Some(loaded) = guard.as_mut() else {
            return false;
        };
        if loaded.family != expected_family || loaded.version != expected_version {
            return false;
        }
        let previous = loaded.scorer.threshold();
        if !loaded.scorer.set_threshold(threshold) {
            return false;
        }
        tracing::info!(
            model_family = expected_family,
            model_version = expected_version,
            previous_threshold = ?previous,
            new_threshold = threshold,
            "ML correlation scorer threshold hot-reloaded"
        );
        true
    }

    /// Restores the active ML correlation scorer's threshold back to its shipped
    /// `default_threshold` (used when a per-site calibration manifest expires or is
    /// cleared by an administrator). Returns `true` if the threshold changed.
    pub fn reset_ml_site_threshold(&self) -> bool {
        let mut guard = self.ml_scorer.lock_recovering();
        let Some(loaded) = guard.as_mut() else {
            return false;
        };
        let previous = loaded.scorer.threshold();
        if !loaded.scorer.reset_threshold_to_default() {
            return false;
        }
        tracing::warn!(
            previous_threshold = ?previous,
            restored_threshold = ?loaded.scorer.default_threshold(),
            "ML correlation scorer threshold reverted to shipped default"
        );
        true
    }

    /// Drains up to `max` aggregated per-process minimum benign scores collected since the
    /// last upload, ready for `POST /api/ml/scores`.
    #[must_use]
    pub fn drain_ml_score_samples(&self, max: usize) -> Vec<(u32, Option<u64>, f32)> {
        let mut samples = self.ml_score_samples.lock_recovering();
        let keys: Vec<(u32, Option<u64>)> = samples.iter().take(max).map(|(k, _)| *k).collect();
        let mut out = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(score) = samples.remove(&key) {
                out.push((key.0, key.1, score));
            }
        }
        out
    }

    /// Records the minimum raw score per `(pid, generation)` for processes without alerts.
    fn record_benign_ml_score(&self, pid: u32, generation: Option<u64>, score: f32) {
        if !score.is_finite() {
            return;
        }
        let mut samples = self.ml_score_samples.lock_recovering();
        let entry = samples.get_or_insert_with((pid, generation), || score);
        if score < *entry {
            *entry = score;
        }
    }

    /// Starts the one-second clock that expires pending web-shell correlations even
    /// when the sensor has stopped producing events. The worker holds only a `Weak`
    /// reference while sleeping, and releases the correlator mutex before log I/O.
    ///
    /// # Errors
    ///
    /// When the ticker thread cannot be spawned.
    pub fn start_correlator_ticker(self: &Arc<Self>) -> io::Result<()> {
        let sink = Arc::downgrade(self);
        thread::Builder::new()
            .name("correlator-tick".into())
            .spawn(move || {
                loop {
                    thread::sleep(Duration::from_secs(1));
                    let Some(sink) = sink.upgrade() else {
                        break;
                    };
                    sink.advance_correlation_time(schema::time::now_ns());
                }
            })?;
        Ok(())
    }

    pub(crate) fn advance_correlation_time(&self, now_ns: u64) {
        let alerts = {
            let mut correlator = self.correlator.lock_recovering();
            correlator.advance_time(now_ns)
        };
        // `BAYES`, the only technique that crosses the kill gate, is never raised by the
        // window expiry, so this path has no shield to pass (docs/response.md).
        self.emit_correlator_alerts(&alerts, None, None);
    }

    /// Cross-event correlation (co-occurrence rules + Bayesian belief), with the ML
    /// scorer's evidence folded into the belief when a scorer is loaded. Scoring runs
    /// inside the correlator lock, on the capture thread. One run cost about 0.7 ms with ONNX
    /// Runtime and costs microseconds since the `Forest` computes the score (#530);
    /// [`super::ml_throttle`] still limits a process to one run per 250 ms of event time (an
    /// exec, a connect or a network flow always runs), which bounds the load of a larger model.
    ///
    /// Each score the model gives is logged at debug with what the entity's belief became
    /// (`RUST_LOG=pipeline::sink::correlation=debug`): `score` and its `llr`, then the
    /// belief's `log_odds` and terms, where `ml_term` is the strongest score so far (decayed),
    /// so a replay shows how close the model brought a process to the alert threshold even
    /// when it raised nothing.
    pub(super) fn correlate(&self, event: &Event) {
        let mut engine = self.correlator.lock_recovering();
        let mut alerts = engine.on_event(event.clone());

        let pid = event.meta().pid;
        let generation = event.meta().process_generation;
        let mut ml_explained: Option<(&'static str, &'static str, ml::Score)> = None;
        if let Some(ref mut loaded) = *self.ml_scorer.lock_recovering()
            && self.ml_throttle.lock_recovering().should_score(event)
            && let Some(raw_score) = ml_raw_score(&loaded.scorer, &engine, pid, generation)
        {
            // Collect per-process min score when no correlator rule alert fired on this event
            // so per-site calibration sees the true benign distribution (including its left tail).
            if alerts.is_empty() {
                self.record_benign_ml_score(pid, generation, raw_score);
            }

            if loaded.scorer.threshold().is_none_or(|t| raw_score < t) {
                let evidence = MlEvidence {
                    score: raw_score,
                    llr: loaded.scorer.score_to_llr_calibrated(raw_score),
                };
                match engine.update_belief_with_ml_and_alert(pid, generation, evidence.llr) {
                    Ok((terms, bayes_alert)) => {
                        tracing::debug!(
                            pid,
                            generation,
                            comm = %event.meta().comm,
                            score = evidence.score,
                            llr = evidence.llr,
                            log_odds = terms.log_odds,
                            behavior = terms.behavior,
                            ml_term = terms.ml,
                            rarity = terms.rarity,
                            "ML evidence folded into the belief"
                        );
                        if let Some(alert) = bayes_alert {
                            alerts.push(alert);
                        }
                    }
                    // Either `MlUpdateError` means the score has no belief to land on, not a
                    // failure: `UnknownPid` when the pid has no event on the bus (`on_event`
                    // skips event types the engine does not correlate), `NoBelief` for an
                    // evicted or replaced entity (#592). Debug, not warn: both are expected,
                    // and the event is still scored, only without the ML term.
                    Err(error) => {
                        tracing::debug!(pid, %error, "ML score not folded into the belief");
                    }
                }

                // Supervised additive models emit a standalone, non-killing `ML_BEHAVIOR`
                // detection (at most once per process incarnation) with top-3 anomaly-driving
                // feature attributions so analyst-facing detections are decoupled from the
                // `BAYES` auto-kill gate.
                if loaded.scorer.is_additive() {
                    let mut alerted = self.ml_alerted.lock_recovering();
                    if alerted.peek(&(pid, generation)).is_none()
                        && let Ok(Some(mut explained)) =
                            loaded
                                .scorer
                                .score_explained(engine.bus(), pid, generation, 31)
                    {
                        retain_anomalous_attributions(&mut explained.attributions, 3);
                        alerted.insert((pid, generation), ());
                        ml_explained = Some((loaded.family, loaded.version, explained));
                    }
                }
            }
        }

        let shield = engine.kill_shield(pid, generation);
        drop(engine); // Unlock correlator before alert emission (log I/O).

        if let Some((family, version, explained)) = ml_explained {
            let entity = entity_key(event.meta());
            let top: Vec<String> = explained
                .attributions
                .iter()
                .map(|a| format!("{}={:.1}", a.feature, a.value))
                .collect();
            let message = format!(
                "pid={pid} comm={}: anomalous ML behavior score={:.4} (top: {})",
                event.meta().comm,
                explained.value,
                top.join(", ")
            );
            let finding = Finding::ml_behavior(
                &entity,
                &message,
                family.to_string(),
                version.to_string(),
                explained,
            );
            self.record(finding, event, Vec::new());
        }

        // The kill gate reads this event's own alerts, never the entity's sticky fused
        // verdict (docs/response.md, "What can trigger a kill").
        self.emit_correlator_alerts(&alerts, Some(event), shield);
    }

    /// Records each correlator alert as a finding, then hands the kill gate the pid of the
    /// last alert that crosses it. `shield` is the correlator's provenance verdict for the
    /// event this batch came from; it is read only for a `BAYES` alert, whose
    /// `trigger_event` is always `None`, so it always resolves to `default_event`: the
    /// pid `shield` was computed for.
    fn emit_correlator_alerts(
        &self,
        alerts: &[correlator::CorrelationAlert],
        default_event: Option<&Event>,
        shield: Option<correlator::KillShield>,
    ) {
        let mut high_confidence_pid = None;
        for alert in alerts {
            let Some(event) = alert.trigger_event.as_deref().or(default_event) else {
                continue;
            };
            let entity = entity_key(event.meta());
            let case_id = correlator_case_id(&entity);
            let source = schema::detection::DetectionSource::Correlator { case_id };
            let finding = Finding {
                entity: &entity,
                technique: alert.technique,
                message: &alert.message,
                source,
                severity: alert.severity,
                score: None,
                attributions: Vec::new(),
            };
            self.record(finding, event, Vec::new());
            if crosses_kill_gate(alert.technique) {
                high_confidence_pid = Some(event.meta().pid);
            }
        }
        if let Some(pid) = high_confidence_pid {
            self.maybe_kill(pid, shield);
        }
    }
}

/// Keeps up to `k` feature attributions that push the score *toward anomalous*
/// (`contribution > 0.0`), ordered by descending contribution.
///
/// `ml::top_attributions` ranks by `|contribution|`, which can surface benign-pulling
/// features (e.g. `parent_is_webserver=0.0` with a large negative contribution) in an
/// anomaly alert message. Falls back to the original `|contribution|` order if no
/// positive contribution is present.
fn retain_anomalous_attributions(
    attributions: &mut Vec<schema::detection::ScoreAttribution>,
    k: usize,
) {
    let mut positive: Vec<_> = attributions
        .iter()
        .filter(|a| a.contribution > 0.0)
        .cloned()
        .collect();
    if positive.is_empty() {
        attributions.truncate(k);
        return;
    }
    positive.sort_by(|a, b| b.contribution.total_cmp(&a.contribution));
    positive.truncate(k);
    *attributions = positive;
}

#[cfg(test)]
mod attribution_filter_tests {
    use schema::detection::ScoreAttribution;

    use super::retain_anomalous_attributions;

    fn attr(feature: &str, value: f64, contribution: f64) -> ScoreAttribution {
        ScoreAttribution {
            feature: feature.to_string(),
            value,
            contribution,
        }
    }

    #[test]
    fn excludes_benign_pulling_negative_contributions_when_positive_exist() {
        let mut attrs = vec![
            attr("parent_is_webserver", 0.0, -0.35),
            attr("parent_is_shell", 1.0, 0.22),
            attr("img_in_tmp", 1.0, 0.18),
            attr("argc", 4.0, 0.09),
            attr("event_count", 6.0, 0.04),
        ];
        retain_anomalous_attributions(&mut attrs, 3);
        let names: Vec<&str> = attrs.iter().map(|a| a.feature.as_str()).collect();
        assert_eq!(names, vec!["parent_is_shell", "img_in_tmp", "argc"]);
    }

    #[test]
    fn falls_back_to_original_order_when_no_positive_contribution_exists() {
        let mut attrs = vec![
            attr("f0", 0.0, -0.10),
            attr("f1", 0.0, -0.05),
            attr("f2", 0.0, 0.0),
            attr("f3", 0.0, -0.01),
        ];
        retain_anomalous_attributions(&mut attrs, 2);
        let names: Vec<&str> = attrs.iter().map(|a| a.feature.as_str()).collect();
        assert_eq!(names, vec!["f0", "f1"]);
    }

    #[test]
    fn locate_model_dir_prefers_newest_primary_and_falls_back_in_order() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let candidates = &[
            ("correlation-gbm-linux", "0.4.0"),
            ("correlation-gbm-linux", "0.3.0"),
            ("correlation-gbm-linux", "0.2.0"),
            ("correlation-gbm-linux", "0.1.0"),
            ("correlation-iforest-linux", "0.1.0"),
        ];

        // Only legacy iforest present -> selects iforest 0.1.0.
        let legacy = root.join("correlation-iforest-linux").join("0.1.0");
        std::fs::create_dir_all(&legacy).unwrap();
        std::fs::write(legacy.join("model.onnx"), b"stub").unwrap();
        let (family, version, found) = super::locate_model_dir_candidates(&[root], candidates);
        assert_eq!((family, version), ("correlation-iforest-linux", "0.1.0"));
        assert_eq!(found, legacy);

        // GBM 0.1.0 added -> prefers GBM 0.1.0 over iforest.
        let gbm_v1 = root.join("correlation-gbm-linux").join("0.1.0");
        std::fs::create_dir_all(&gbm_v1).unwrap();
        std::fs::write(gbm_v1.join("model.onnx"), b"stub").unwrap();
        let (family, version, found) = super::locate_model_dir_candidates(&[root], candidates);
        assert_eq!((family, version), ("correlation-gbm-linux", "0.1.0"));
        assert_eq!(found, gbm_v1);

        // GBM 0.2.0 added -> prefers GBM 0.2.0 over GBM 0.1.0.
        let gbm_v2 = root.join("correlation-gbm-linux").join("0.2.0");
        std::fs::create_dir_all(&gbm_v2).unwrap();
        std::fs::write(gbm_v2.join("model.onnx"), b"stub").unwrap();
        let (family, version, found) = super::locate_model_dir_candidates(&[root], candidates);
        assert_eq!((family, version), ("correlation-gbm-linux", "0.2.0"));
        assert_eq!(found, gbm_v2);

        // GBM 0.3.0 added -> prefers GBM 0.3.0 over GBM 0.2.0.
        let gbm_v3 = root.join("correlation-gbm-linux").join("0.3.0");
        std::fs::create_dir_all(&gbm_v3).unwrap();
        std::fs::write(gbm_v3.join("model.onnx"), b"stub").unwrap();
        let (family, version, found) = super::locate_model_dir_candidates(&[root], candidates);
        assert_eq!((family, version), ("correlation-gbm-linux", "0.3.0"));
        assert_eq!(found, gbm_v3);

        // GBM 0.4.0 added -> prefers GBM 0.4.0 over GBM 0.3.0.
        let gbm_v4 = root.join("correlation-gbm-linux").join("0.4.0");
        std::fs::create_dir_all(&gbm_v4).unwrap();
        std::fs::write(gbm_v4.join("model.onnx"), b"stub").unwrap();
        let (family, version, found) = super::locate_model_dir_candidates(&[root], candidates);
        assert_eq!((family, version), ("correlation-gbm-linux", "0.4.0"));
        assert_eq!(found, gbm_v4);
    }

    #[test]
    fn reload_correlation_scorer_distinguishes_absent_loaded_and_failed() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();

        // Empty root (no model.onnx) -> Absent (unless cwd has ml/registry, use isolated check
        // by placing a corrupt model.onnx under the preferred candidate path first).
        let (primary_family, primary_version) = crate::host::MODEL_CANDIDATES[0];
        let dir = root.join(primary_family).join(primary_version);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("model.onnx"), b"not a valid onnx model").unwrap();
        assert!(matches!(
            super::reload_correlation_scorer(root),
            crate::sink::content::Load::Failed
        ));

        // Replace with a real valid ONNX fixture -> Loaded with exact identity.
        let fixture = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../ml/tests/fixtures/additive_gbm_tiny.onnx");
        std::fs::copy(&fixture, dir.join("model.onnx")).unwrap();
        match super::reload_correlation_scorer(root) {
            crate::sink::content::Load::Loaded(loaded) => {
                assert_eq!(
                    (loaded.family, loaded.version),
                    (primary_family, primary_version)
                );
            }
            _ => panic!("expected Load::Loaded for valid ONNX model"),
        }
    }
}
