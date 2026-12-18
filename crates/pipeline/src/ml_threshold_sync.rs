//! Per-site ML threshold calibration loop:
//! 1. Uploads bounded batches of benign per-process correlation scores to `POST /api/ml/scores`.
//! 2. Polls `GET /api/ml/threshold` for the tenant's Ed25519-signed [`SiteCalibrationManifest`].
//! 3. Verifies signature, freshness, expiry, and model match, persists the manifest atomically
//!    under `<content_root>/ml/site-threshold.json`, and hot-reloads the threshold in
//!    [`DetectionSink`] without restarting the agent or replacing `model.onnx`.
//!
//! Off unless a `snapshot` key is embedded (`updater::key::SNAPSHOT_PUBLIC_KEY`) and the sink
//! has an ML correlation scorer loaded.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};

use anyhow::Context as _;
use serde::{Deserialize, Serialize};
use transport::{TransportClient, TransportError};
use updater::{
    SiteCalibrationManifest, UpdaterError, ml_threshold::DEFAULT_ML_THRESHOLD_MAX_AGE_SECS,
};

use crate::sink::DetectionSink;

/// Maximum samples uploaded per `POST /api/ml/scores` request (mirrors server cap).
pub const MAX_UPLOAD_BATCH: usize = 500;

/// Default sync cadence; overridable for lab tests via `SYNTHAEA_ML_THRESHOLD_POLL_SECS`.
const POLL_INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);
const MIN_POLL_SECS: u64 = 5;
const POLL_ENV: &str = "SYNTHAEA_ML_THRESHOLD_POLL_SECS";

fn threshold_manifest_path(content_root: &Path) -> PathBuf {
    content_root.join("ml").join("site-threshold.json")
}

fn threshold_watermark_path(content_root: &Path) -> PathBuf {
    content_root.join("ml").join("site-threshold.watermark")
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ThresholdWatermark {
    model_family: String,
    model_version: String,
    calibrated_at: u64,
    /// True when the manifest at `calibrated_at` was explicitly revoked (404 reset
    /// or 14-day hot-expiry), so replaying the exact same timestamp on startup is
    /// also rejected.
    #[serde(default)]
    revoked: bool,
}

fn load_watermark_record(
    content_root: &Path,
    model_family: &str,
    model_version: &str,
) -> Option<ThresholdWatermark> {
    let bytes = std::fs::read(threshold_watermark_path(content_root)).ok()?;
    let wm: ThresholdWatermark = serde_json::from_slice(&bytes).ok()?;
    if wm.model_family != model_family || wm.model_version != model_version {
        return None;
    }
    Some(wm)
}

fn load_watermark(content_root: &Path, model_family: &str, model_version: &str) -> Option<u64> {
    load_watermark_record(content_root, model_family, model_version).map(|wm| wm.calibrated_at)
}

fn persist_watermark(
    content_root: &Path,
    model_family: &str,
    model_version: &str,
    calibrated_at: u64,
    revoked: bool,
) {
    let (best, best_revoked) =
        match load_watermark_record(content_root, model_family, model_version) {
            Some(prev) if prev.calibrated_at > calibrated_at => (prev.calibrated_at, prev.revoked),
            Some(prev) if prev.calibrated_at == calibrated_at => {
                (calibrated_at, prev.revoked || revoked)
            }
            _ => (calibrated_at, revoked),
        };
    let dest = threshold_watermark_path(content_root);
    if let Some(dir) = dest.parent()
        && let Err(e) = std::fs::create_dir_all(dir)
    {
        tracing::warn!(path = %dir.display(), error = %e, "ml threshold sync: failed to create watermark dir");
        return;
    }
    let wm = ThresholdWatermark {
        model_family: model_family.to_owned(),
        model_version: model_version.to_owned(),
        calibrated_at: best,
        revoked: best_revoked,
    };
    if let Ok(bytes) = serde_json::to_vec(&wm)
        && let Err(e) = updater::fsutil::write_atomically(content_root, &dest, &bytes)
    {
        tracing::warn!(path = %dest.display(), error = %e, "ml threshold sync: failed to persist watermark");
    }
}

/// Wire payload matching `server/lib/content/ml-site-threshold-publish.ts` (`MlScoreBatchPayload`).
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ScoreBatchRequest<'a> {
    pub model_family: &'a str,
    pub model_version: &'a str,
    pub samples: Vec<ScoreSampleWire>,
}

/// One per-process minimum score entry in [`ScoreBatchRequest`].
#[derive(Debug, Clone, Serialize)]
pub(crate) struct ScoreSampleWire {
    pub pid: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub generation: Option<u64>,
    pub score: f64,
}

/// Outcome of one threshold poll.
#[derive(Debug, PartialEq)]
pub(crate) enum ThresholdOutcome {
    /// Control plane has not published a threshold for this tenant/model yet (HTTP 404).
    NothingPublished,
    /// Server's manifest matches the `calibrated_at` already on disk.
    UpToDate,
    /// Server offered an older `calibrated_at` than the one on disk; ignored.
    OlderOffer { offered: u64, current: u64 },
    /// Server's manifest is past the maximum age; ignored.
    Expired { calibrated_at: u64 },
    /// Verified manifest was persisted and its threshold should be applied.
    Applied {
        calibrated_at: u64,
        threshold: f64,
        process_count: u64,
        hosts_covered: u64,
    },
}

/// Transport abstraction for unit tests without a live HTTP server.
pub(crate) trait MlCalibrationSource {
    fn upload_scores(&self, batch: &ScoreBatchRequest<'_>) -> anyhow::Result<()>;
    fn fetch_threshold(
        &self,
        model_family: &str,
        model_version: &str,
    ) -> anyhow::Result<Option<SiteCalibrationManifest>>;
}

impl MlCalibrationSource for TransportClient {
    fn upload_scores(&self, batch: &ScoreBatchRequest<'_>) -> anyhow::Result<()> {
        let _: serde_json::Value = self.post_json(&self.config().ml_scores_url(), batch)?;
        Ok(())
    }

    fn fetch_threshold(
        &self,
        model_family: &str,
        model_version: &str,
    ) -> anyhow::Result<Option<SiteCalibrationManifest>> {
        let url = self.config().ml_threshold_url(model_family, model_version);
        match self.get_json(&url) {
            Ok(manifest) => Ok(Some(manifest)),
            Err(TransportError::ServerError { status: 404, .. }) => Ok(None),
            Err(e) => Err(e.into()),
        }
    }
}

/// Checks a manifest against the tenant this host enrolled into. With no known tenant (a host
/// enrolled before the server returned one) nothing is checked, which is the behaviour before
/// the pin existed; with one, [`SiteCalibrationManifest::check_tenant`] decides.
fn check_expected_tenant(
    manifest: &SiteCalibrationManifest,
    expected_tenant: Option<&str>,
) -> Result<(), UpdaterError> {
    match expected_tenant {
        Some(tenant) => manifest.check_tenant(tenant),
        None => Ok(()),
    }
}

/// Reads and verifies the cached manifest on disk, returning `None` if absent, invalid,
/// for a different model, for a different tenant than `expected_tenant` (when known), expired,
/// or rolled back behind the persisted anti-rollback watermark.
pub(crate) fn load_verified_cached_manifest(
    content_root: &Path,
    model_family: &str,
    model_version: &str,
    expected_tenant: Option<&str>,
    now_secs: u64,
) -> Option<SiteCalibrationManifest> {
    let bytes = std::fs::read(threshold_manifest_path(content_root)).ok()?;
    let manifest: SiteCalibrationManifest = serde_json::from_slice(&bytes).ok()?;
    manifest.verify_signature().ok()?;
    manifest.check_model(model_family, model_version).ok()?;
    check_expected_tenant(&manifest, expected_tenant).ok()?;
    if manifest.is_expired(now_secs, DEFAULT_ML_THRESHOLD_MAX_AGE_SECS) {
        return None;
    }
    if let Some(wm) = load_watermark_record(content_root, model_family, model_version)
        && (manifest.calibrated_at < wm.calibrated_at
            || (wm.revoked && manifest.calibrated_at == wm.calibrated_at))
    {
        return None;
    }
    Some(manifest)
}

fn calibrated_at_in_force(
    content_root: &Path,
    model_family: &str,
    model_version: &str,
) -> Option<u64> {
    let cached = std::fs::read(threshold_manifest_path(content_root))
        .ok()
        .and_then(|bytes| serde_json::from_slice::<SiteCalibrationManifest>(&bytes).ok())
        .filter(|m| {
            m.verify_signature().is_ok() && m.check_model(model_family, model_version).is_ok()
        })
        .map(|m| m.calibrated_at);
    let watermark = load_watermark(content_root, model_family, model_version);
    match (cached, watermark) {
        (Some(a), Some(b)) => Some(a.max(b)),
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    }
}

/// Uploads any pending benign per-process scores drained from `sink`.
pub(crate) fn upload_pending_scores(
    source: &dyn MlCalibrationSource,
    samples: Vec<(u32, Option<u64>, f32)>,
    model_family: &str,
    model_version: &str,
) -> anyhow::Result<usize> {
    if samples.is_empty() {
        return Ok(0);
    }
    let wire: Vec<ScoreSampleWire> = samples
        .into_iter()
        .filter(|(pid, _, score)| *pid > 0 && score.is_finite())
        .take(MAX_UPLOAD_BATCH)
        .map(|(pid, generation, score)| ScoreSampleWire {
            pid,
            generation,
            score: f64::from(score),
        })
        .collect();
    if wire.is_empty() {
        return Ok(0);
    }
    let count = wire.len();
    let batch = ScoreBatchRequest {
        model_family,
        model_version,
        samples: wire,
    };
    source
        .upload_scores(&batch)
        .context("uploading benign ML score samples")?;
    Ok(count)
}

/// Polls, verifies, and persists a per-site threshold manifest when newer than what is on disk.
///
/// # Errors
///
/// Returns an error if transport fails, the manifest signature/model/bounds are invalid,
/// the timestamp is in the future, or atomic persistence fails. The threshold in force is
/// untouched on any error.
pub(crate) fn poll_threshold_once(
    source: &dyn MlCalibrationSource,
    content_root: &Path,
    model_family: &str,
    model_version: &str,
    expected_tenant: Option<&str>,
    now_secs: u64,
) -> anyhow::Result<ThresholdOutcome> {
    let Some(manifest) = source
        .fetch_threshold(model_family, model_version)
        .context("fetching ML site threshold manifest")?
    else {
        return Ok(ThresholdOutcome::NothingPublished);
    };

    manifest
        .verify_signature()
        .context("ML site threshold manifest signature invalid")?;
    manifest
        .check_model(model_family, model_version)
        .context("ML site threshold manifest model mismatch")?;
    check_expected_tenant(&manifest, expected_tenant)
        .context("ML site threshold manifest tenant mismatch")?;

    match manifest.check_freshness(
        calibrated_at_in_force(content_root, model_family, model_version),
        now_secs,
    ) {
        Ok(()) => {}
        Err(UpdaterError::SnapshotNotNewer { offered, current }) if offered == current => {
            return Ok(ThresholdOutcome::UpToDate);
        }
        Err(UpdaterError::SnapshotNotNewer { offered, current }) => {
            return Ok(ThresholdOutcome::OlderOffer { offered, current });
        }
        Err(e) => return Err(e.into()),
    }

    if manifest.is_expired(now_secs, DEFAULT_ML_THRESHOLD_MAX_AGE_SECS) {
        return Ok(ThresholdOutcome::Expired {
            calibrated_at: manifest.calibrated_at,
        });
    }

    let dest = threshold_manifest_path(content_root);
    if let Some(dir) = dest.parent() {
        std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    }
    let bytes = serde_json::to_vec_pretty(&manifest).context("serializing verified manifest")?;
    updater::fsutil::write_atomically(content_root, &dest, &bytes)
        .with_context(|| format!("writing {}", dest.display()))?;
    persist_watermark(
        content_root,
        model_family,
        model_version,
        manifest.calibrated_at,
        false,
    );

    Ok(ThresholdOutcome::Applied {
        calibrated_at: manifest.calibrated_at,
        threshold: manifest.threshold,
        process_count: manifest.process_count,
        hosts_covered: manifest.hosts_covered,
    })
}

/// Action taken by [`sync_threshold_step`] on the live scorer.
#[derive(Debug, PartialEq)]
pub(crate) enum SyncAction {
    /// Keep whatever threshold is currently active.
    Keep,
    /// Hot-reload the scorer to `threshold`.
    Apply {
        calibrated_at: u64,
        threshold: f64,
        process_count: u64,
        hosts_covered: u64,
    },
    /// Revert the scorer back to its shipped default threshold.
    ResetToDefault { reason: &'static str },
}

fn remove_cached_manifest(content_root: &Path) {
    let path = threshold_manifest_path(content_root);
    if let Err(e) = updater::fsutil::remove_file_under(content_root, &path) {
        tracing::warn!(
            path = %path.display(),
            error = %e,
            "ml threshold sync: failed to remove cached site threshold manifest"
        );
    }
}

/// Runs one threshold poll and reconciles the active in-memory threshold against server
/// resets (404) and the 14-day manifest TTL (hot-expiry, even when the server is unreachable).
pub(crate) fn sync_threshold_step(
    source: &dyn MlCalibrationSource,
    content_root: &Path,
    model_family: &str,
    model_version: &str,
    expected_tenant: Option<&str>,
    now_secs: u64,
    active_calibrated_at: &mut Option<u64>,
) -> SyncAction {
    match poll_threshold_once(
        source,
        content_root,
        model_family,
        model_version,
        expected_tenant,
        now_secs,
    ) {
        Ok(ThresholdOutcome::Applied {
            calibrated_at,
            threshold,
            process_count,
            hosts_covered,
        }) => {
            *active_calibrated_at = Some(calibrated_at);
            return SyncAction::Apply {
                calibrated_at,
                threshold,
                process_count,
                hosts_covered,
            };
        }
        Ok(ThresholdOutcome::NothingPublished) => {
            if let Some(cal_at) = active_calibrated_at.take() {
                persist_watermark(content_root, model_family, model_version, cal_at, true);
                remove_cached_manifest(content_root);
                return SyncAction::ResetToDefault {
                    reason: "server has no active site threshold (404)",
                };
            }
            remove_cached_manifest(content_root);
            tracing::debug!("ml threshold sync: nothing published yet");
            return SyncAction::Keep;
        }
        Ok(ThresholdOutcome::UpToDate) => {
            tracing::debug!("ml threshold sync: up to date");
        }
        Ok(ThresholdOutcome::OlderOffer { offered, current }) => {
            tracing::warn!(
                offered,
                current,
                "ml threshold sync: server offered older threshold, ignored"
            );
        }
        Ok(ThresholdOutcome::Expired { calibrated_at }) => {
            tracing::warn!(
                calibrated_at,
                "ml threshold sync: server threshold is expired, ignored"
            );
        }
        Err(e) => {
            tracing::warn!(
                error = %format!("{e:#}"),
                "ml threshold sync: poll failed"
            );
        }
    }

    if let Some(cal_at) = *active_calibrated_at
        && updater::snapshot::is_expired(cal_at, now_secs, DEFAULT_ML_THRESHOLD_MAX_AGE_SECS)
    {
        persist_watermark(content_root, model_family, model_version, cal_at, true);
        remove_cached_manifest(content_root);
        *active_calibrated_at = None;
        return SyncAction::ResetToDefault {
            reason: "active site threshold exceeded 14-day TTL",
        };
    }

    SyncAction::Keep
}

fn poll_interval(override_secs: Option<&str>) -> Duration {
    match override_secs.and_then(|v| v.trim().parse::<u64>().ok()) {
        Some(secs) => Duration::from_secs(secs.max(MIN_POLL_SECS)),
        None => POLL_INTERVAL,
    }
}

fn jittered(interval: Duration) -> Duration {
    let mut bytes = [0u8; 4];
    if getrandom::fill(&mut bytes).is_err() {
        return interval;
    }
    let fraction = f64::from(u32::from_le_bytes(bytes)) / f64::from(u32::MAX);
    interval.mul_f64(0.9 + 0.2 * fraction)
}

fn apply_cached_threshold_for(
    sink: &DetectionSink,
    content_root: &Path,
    model_family: &str,
    model_version: &str,
    expected_tenant: Option<&str>,
    now_secs: u64,
) -> Option<u64> {
    let cached = load_verified_cached_manifest(
        content_root,
        model_family,
        model_version,
        expected_tenant,
        now_secs,
    )?;
    #[allow(clippy::cast_possible_truncation)]
    let threshold_f32 = cached.threshold as f32;
    if sink.apply_ml_site_threshold_for(model_family, model_version, threshold_f32) {
        tracing::info!(
            model_family,
            model_version,
            calibrated_at = cached.calibrated_at,
            threshold = cached.threshold,
            "ml threshold sync: applied cached verified site threshold"
        );
        return Some(cached.calibrated_at);
    }
    None
}

/// Starts the per-site ML threshold sync thread when a `snapshot` verification key is
/// embedded. Follows live [`DetectionSink::ml_model_identity`] across `reload_content`
/// swaps (including when a scorer is loaded after startup).
///
/// `expected_tenant` is the tenant this host enrolled into. When `Some`, every manifest, cached
/// or fetched, must name it (a schema v2 manifest for another tenant is refused). When `None`
/// (a host enrolled before the server returned a tenant) no tenant is checked.
pub fn spawn_if_enabled(
    client: Arc<TransportClient>,
    content_root: PathBuf,
    sink: Arc<DetectionSink>,
    expected_tenant: Option<&str>,
) {
    if updater::key::SNAPSHOT_PUBLIC_KEY.is_none() {
        tracing::info!("ml threshold sync: off, this build embeds no snapshot key");
        return;
    }

    let expected_tenant = expected_tenant.map(str::to_owned);
    if expected_tenant.is_none() {
        tracing::info!(
            "ml threshold sync: no enrolled tenant recorded, manifests are not pinned to a tenant"
        );
    }

    // Immediately apply any verified, non-expired cached threshold on startup.
    let mut active_identity = sink.ml_model_identity();
    let mut active_calibrated_at = active_identity.and_then(|(family, version)| {
        apply_cached_threshold_for(
            &sink,
            &content_root,
            family,
            version,
            expected_tenant.as_deref(),
            crate::clock::unix_now_secs(),
        )
    });

    let interval = poll_interval(std::env::var(POLL_ENV).ok().as_deref());
    let spawned = std::thread::Builder::new()
        .name("ml-threshold-sync".into())
        .spawn(move || {
            std::thread::sleep(jittered(Duration::from_secs(30).min(interval)));
            loop {
                let current_identity = sink.ml_model_identity();
                if current_identity != active_identity {
                    active_identity = current_identity;
                    active_calibrated_at = active_identity.and_then(|(family, version)| {
                        apply_cached_threshold_for(
                            &sink,
                            &content_root,
                            family,
                            version,
                            expected_tenant.as_deref(),
                            crate::clock::unix_now_secs(),
                        )
                    });
                }

                if let Some((model_family, model_version)) = active_identity {
                    let pending = sink.drain_ml_score_samples(MAX_UPLOAD_BATCH);
                    match upload_pending_scores(&*client, pending, model_family, model_version) {
                        Ok(0) => {}
                        Ok(n) => {
                            tracing::debug!(
                                model_family,
                                model_version,
                                samples = n,
                                "ml threshold sync: uploaded benign scores"
                            );
                        }
                        Err(e) => tracing::warn!(
                            error = %format!("{e:#}"),
                            "ml threshold sync: benign score upload failed"
                        ),
                    }

                    match sync_threshold_step(
                        &*client,
                        &content_root,
                        model_family,
                        model_version,
                        expected_tenant.as_deref(),
                        crate::clock::unix_now_secs(),
                        &mut active_calibrated_at,
                    ) {
                        SyncAction::Apply {
                            calibrated_at,
                            threshold,
                            process_count,
                            hosts_covered,
                        } => {
                            #[allow(clippy::cast_possible_truncation)]
                            let threshold_f32 = threshold as f32;
                            if sink.apply_ml_site_threshold_for(
                                model_family,
                                model_version,
                                threshold_f32,
                            ) {
                                tracing::info!(
                                    model_family,
                                    model_version,
                                    calibrated_at,
                                    threshold,
                                    process_count,
                                    hosts_covered,
                                    "ml threshold sync: applied new site threshold"
                                );
                            }
                        }
                        SyncAction::ResetToDefault { reason } => {
                            sink.reset_ml_site_threshold();
                            tracing::warn!(
                                model_family,
                                model_version,
                                reason,
                                "ml threshold sync: reverted to shipped default threshold"
                            );
                        }
                        SyncAction::Keep => {}
                    }
                }

                std::thread::sleep(jittered(interval));
            }
        });
    if let Err(e) = spawned {
        tracing::warn!(error = %e, "ml threshold sync: could not start thread");
    }
}

#[cfg(all(test, feature = "test-key"))]
mod tests {
    use std::cell::RefCell;

    use updater::ml_threshold::{KIND_ML_SITE_THRESHOLD, ML_THRESHOLD_SCHEMA_VERSION};

    use super::*;

    const NOW: u64 = 1_797_336_000;
    const FAMILY: &str = "correlation-gbm-linux";
    const VERSION: &str = "0.1.0";

    fn signed_manifest(calibrated_at: u64, threshold: f64) -> SiteCalibrationManifest {
        let mut m = SiteCalibrationManifest {
            benign_baseline_rate: 1000.0,
            calibrated_at,
            fp_budget_per_endpoint_day: 5.0,
            hosts_covered: 3,
            kind: KIND_ML_SITE_THRESHOLD.into(),
            model_family: FAMILY.into(),
            model_version: VERSION.into(),
            process_count: 1200,
            schema_version: ML_THRESHOLD_SCHEMA_VERSION,
            signature: String::new(),
            tenant_id: Some("tenant-test".into()),
            threshold,
        };
        m.sign(&updater::key::test_snapshot_key_pair());
        m
    }

    struct FakeSource {
        uploaded: RefCell<Vec<usize>>,
        manifest: RefCell<Option<SiteCalibrationManifest>>,
    }

    impl MlCalibrationSource for FakeSource {
        fn upload_scores(&self, batch: &ScoreBatchRequest<'_>) -> anyhow::Result<()> {
            self.uploaded.borrow_mut().push(batch.samples.len());
            Ok(())
        }

        fn fetch_threshold(
            &self,
            _model_family: &str,
            _model_version: &str,
        ) -> anyhow::Result<Option<SiteCalibrationManifest>> {
            Ok(self.manifest.borrow().clone())
        }
    }

    #[test]
    fn poll_verifies_persists_and_enforces_monotonicity_and_expiry() {
        let dir = tempfile::tempdir().unwrap();
        let source = FakeSource {
            uploaded: RefCell::new(Vec::new()),
            manifest: RefCell::new(Some(signed_manifest(NOW, -0.0412))),
        };

        // First poll applies and persists.
        let outcome = poll_threshold_once(&source, dir.path(), FAMILY, VERSION, None, NOW).unwrap();
        assert_eq!(
            outcome,
            ThresholdOutcome::Applied {
                calibrated_at: NOW,
                threshold: -0.0412,
                process_count: 1200,
                hosts_covered: 3,
            }
        );

        // Cached manifest reloads cleanly on startup.
        let cached =
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, None, NOW + 60).unwrap();
        assert_eq!(cached.threshold, -0.0412);

        // Same timestamp -> UpToDate.
        assert_eq!(
            poll_threshold_once(&source, dir.path(), FAMILY, VERSION, None, NOW + 10).unwrap(),
            ThresholdOutcome::UpToDate
        );

        // Older timestamp -> OlderOffer.
        *source.manifest.borrow_mut() = Some(signed_manifest(NOW - 10, -0.05));
        assert_eq!(
            poll_threshold_once(&source, dir.path(), FAMILY, VERSION, None, NOW + 10).unwrap(),
            ThresholdOutcome::OlderOffer {
                offered: NOW - 10,
                current: NOW,
            }
        );

        // Tampered manifest is rejected without touching disk.
        let mut tampered = signed_manifest(NOW + 100, -0.05);
        tampered.threshold = -0.09;
        *source.manifest.borrow_mut() = Some(tampered);
        assert!(
            poll_threshold_once(&source, dir.path(), FAMILY, VERSION, None, NOW + 100).is_err()
        );
        let still_cached =
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, None, NOW + 100).unwrap();
        assert_eq!(still_cached.threshold, -0.0412);
    }

    #[test]
    fn upload_pending_scores_skips_empty_and_filters_non_finite() {
        let source = FakeSource {
            uploaded: RefCell::new(Vec::new()),
            manifest: RefCell::new(None),
        };
        assert_eq!(
            upload_pending_scores(&source, vec![], FAMILY, VERSION).unwrap(),
            0
        );
        assert!(source.uploaded.borrow().is_empty());

        let count = upload_pending_scores(
            &source,
            vec![(100, Some(1), 0.05), (0, None, 0.1), (101, None, f32::NAN)],
            FAMILY,
            VERSION,
        )
        .unwrap();
        assert_eq!(count, 1);
        assert_eq!(*source.uploaded.borrow(), vec![1]);
    }

    struct FailingSource;

    impl MlCalibrationSource for FailingSource {
        fn upload_scores(&self, _batch: &ScoreBatchRequest<'_>) -> anyhow::Result<()> {
            Err(anyhow::anyhow!("network down"))
        }

        fn fetch_threshold(
            &self,
            _model_family: &str,
            _model_version: &str,
        ) -> anyhow::Result<Option<SiteCalibrationManifest>> {
            Err(anyhow::anyhow!("network down"))
        }
    }

    #[test]
    fn hot_expiry_resets_to_default_and_clears_cache_even_when_offline() {
        let dir = tempfile::tempdir().unwrap();
        let source = FakeSource {
            uploaded: RefCell::new(Vec::new()),
            manifest: RefCell::new(Some(signed_manifest(NOW, -0.0412))),
        };
        let mut active = None;

        // Initial apply persists manifest and tracks active_calibrated_at.
        let act = sync_threshold_step(&source, dir.path(), FAMILY, VERSION, None, NOW, &mut active);
        assert!(matches!(
            act,
            SyncAction::Apply {
                calibrated_at: NOW,
                ..
            }
        ));
        assert_eq!(active, Some(NOW));
        assert!(threshold_manifest_path(dir.path()).exists());

        // While offline and still within TTL -> keep active site threshold.
        let before_expiry = NOW + DEFAULT_ML_THRESHOLD_MAX_AGE_SECS - 60;
        let act = sync_threshold_step(
            &FailingSource,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            before_expiry,
            &mut active,
        );
        assert_eq!(act, SyncAction::Keep);
        assert_eq!(active, Some(NOW));

        // Past 14-day TTL while offline -> reset to default and remove cached file.
        let after_expiry = NOW + DEFAULT_ML_THRESHOLD_MAX_AGE_SECS + 1;
        let act = sync_threshold_step(
            &FailingSource,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            after_expiry,
            &mut active,
        );
        assert!(matches!(act, SyncAction::ResetToDefault { .. }));
        assert_eq!(active, None);
        assert!(!threshold_manifest_path(dir.path()).exists());

        // Subsequent tick while still expired stays Keep (no repeated resets).
        let act = sync_threshold_step(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            after_expiry + 60,
            &mut active,
        );
        assert_eq!(act, SyncAction::Keep);
        assert_eq!(active, None);

        // Fresh manifest published later recovers cleanly.
        let fresh_ts = after_expiry + 120;
        *source.manifest.borrow_mut() = Some(signed_manifest(fresh_ts, -0.025));
        let act = sync_threshold_step(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            fresh_ts,
            &mut active,
        );
        assert!(matches!(
            act,
            SyncAction::Apply {
                calibrated_at,
                threshold,
                ..
            } if calibrated_at == fresh_ts && (threshold - (-0.025)).abs() < 1e-9
        ));
        assert_eq!(active, Some(fresh_ts));
    }

    #[test]
    fn server_404_resets_active_threshold_and_clears_cached_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let source = FakeSource {
            uploaded: RefCell::new(Vec::new()),
            manifest: RefCell::new(Some(signed_manifest(NOW, -0.0412))),
        };
        let mut active = None;

        // Apply site threshold first.
        let act = sync_threshold_step(&source, dir.path(), FAMILY, VERSION, None, NOW, &mut active);
        assert!(matches!(act, SyncAction::Apply { .. }));
        assert!(threshold_manifest_path(dir.path()).exists());

        // Admin resets override on server -> HTTP 404 (None).
        *source.manifest.borrow_mut() = None;
        let act = sync_threshold_step(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            NOW + 60,
            &mut active,
        );
        assert!(matches!(act, SyncAction::ResetToDefault { .. }));
        assert_eq!(active, None);
        assert!(!threshold_manifest_path(dir.path()).exists());

        // Subsequent 404 is a no-op (Keep).
        let act = sync_threshold_step(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            NOW + 120,
            &mut active,
        );
        assert_eq!(act, SyncAction::Keep);

        // Anti-rollback: replaying the same or older manifest after a 404 must be rejected.
        *source.manifest.borrow_mut() = Some(signed_manifest(NOW, -0.0412));
        let act = sync_threshold_step(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            NOW + 180,
            &mut active,
        );
        assert_eq!(act, SyncAction::Keep);
        assert_eq!(active, None);

        *source.manifest.borrow_mut() = Some(signed_manifest(NOW - 30, -0.0499));
        let act = sync_threshold_step(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            NOW + 180,
            &mut active,
        );
        assert_eq!(act, SyncAction::Keep);
        assert_eq!(active, None);

        // A strictly newer manifest after a 404 still applies cleanly.
        *source.manifest.borrow_mut() = Some(signed_manifest(NOW + 240, -0.031));
        let act = sync_threshold_step(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            NOW + 240,
            &mut active,
        );
        assert!(matches!(
            act,
            SyncAction::Apply { calibrated_at, .. } if calibrated_at == NOW + 240
        ));
        assert_eq!(active, Some(NOW + 240));
    }

    #[test]
    fn hot_expiry_resets_when_server_still_serves_same_expired_manifest() {
        let dir = tempfile::tempdir().unwrap();
        let source = FakeSource {
            uploaded: RefCell::new(Vec::new()),
            manifest: RefCell::new(Some(signed_manifest(NOW, -0.0412))),
        };
        let mut active = None;

        let act = sync_threshold_step(&source, dir.path(), FAMILY, VERSION, None, NOW, &mut active);
        assert!(matches!(act, SyncAction::Apply { .. }));

        // Server still serves the same manifest (`UpToDate`), now past 14-day TTL -> resets!
        let after_expiry = NOW + DEFAULT_ML_THRESHOLD_MAX_AGE_SECS + 1;
        let act = sync_threshold_step(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            after_expiry,
            &mut active,
        );
        assert!(matches!(act, SyncAction::ResetToDefault { .. }));
        assert_eq!(active, None);
        assert!(!threshold_manifest_path(dir.path()).exists());
    }

    #[test]
    fn startup_cache_load_rejects_rollback_and_revoked_watermark_replay() {
        let dir = tempfile::tempdir().unwrap();
        let source = FakeSource {
            uploaded: RefCell::new(Vec::new()),
            manifest: RefCell::new(Some(signed_manifest(NOW, -0.0412))),
        };
        let mut active = None;

        // Apply at NOW -> watermark is (NOW, revoked=false); startup reload accepts NOW.
        let act = sync_threshold_step(&source, dir.path(), FAMILY, VERSION, None, NOW, &mut active);
        assert!(matches!(act, SyncAction::Apply { .. }));
        assert!(
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, None, NOW + 30).is_some()
        );

        // Overwrite cached manifest on disk with an older validly signed manifest -> rejected.
        let older_bytes = serde_json::to_vec(&signed_manifest(NOW - 60, -0.05)).unwrap();
        std::fs::write(threshold_manifest_path(dir.path()), &older_bytes).unwrap();
        assert!(
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, None, NOW + 30).is_none()
        );

        // Restore NOW and trigger a 404 reset -> watermark becomes (NOW, revoked=true).
        let now_bytes = serde_json::to_vec(&signed_manifest(NOW, -0.0412)).unwrap();
        std::fs::write(threshold_manifest_path(dir.path()), &now_bytes).unwrap();
        *source.manifest.borrow_mut() = None;
        let act = sync_threshold_step(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            NOW + 60,
            &mut active,
        );
        assert!(matches!(act, SyncAction::ResetToDefault { .. }));
        assert!(!threshold_manifest_path(dir.path()).exists());

        // Replaying the exact revoked manifest back onto disk before restart -> rejected.
        std::fs::write(threshold_manifest_path(dir.path()), &now_bytes).unwrap();
        assert!(
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, None, NOW + 90).is_none()
        );

        // A strictly newer manifest applied afterwards clears revoked and reloads cleanly.
        *source.manifest.borrow_mut() = Some(signed_manifest(NOW + 120, -0.031));
        let act = sync_threshold_step(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            None,
            NOW + 120,
            &mut active,
        );
        assert!(matches!(act, SyncAction::Apply { .. }));
        let reloaded =
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, None, NOW + 150).unwrap();
        assert_eq!(reloaded.calibrated_at, NOW + 120);
        assert_eq!(reloaded.threshold, -0.031);

        // Legacy watermark JSON without the `revoked` field still enforces `< calibrated_at`.
        let legacy_wm = format!(
            r#"{{"model_family":"{FAMILY}","model_version":"{VERSION}","calibrated_at":{}}}"#,
            NOW + 120
        );
        std::fs::write(threshold_watermark_path(dir.path()), legacy_wm).unwrap();
        assert!(
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, None, NOW + 150).is_some()
        );
        std::fs::write(threshold_manifest_path(dir.path()), &now_bytes).unwrap();
        assert!(
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, None, NOW + 150).is_none()
        );
    }

    // ── Tenant pinning (`expected_tenant`) ─────────────────────────────────

    const TENANT: &str = "tenant-test";

    fn fake_source(manifest: SiteCalibrationManifest) -> FakeSource {
        FakeSource {
            uploaded: RefCell::new(Vec::new()),
            manifest: RefCell::new(Some(manifest)),
        }
    }

    #[test]
    fn matching_tenant_is_accepted_on_fetch_and_on_cached_load() {
        let dir = tempfile::tempdir().unwrap();
        let source = fake_source(signed_manifest(NOW, -0.0412));

        let outcome =
            poll_threshold_once(&source, dir.path(), FAMILY, VERSION, Some(TENANT), NOW).unwrap();
        assert!(matches!(outcome, ThresholdOutcome::Applied { .. }));

        let cached =
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, Some(TENANT), NOW + 60)
                .expect("a manifest for this tenant loads from the cache");
        assert_eq!(cached.tenant_id.as_deref(), Some(TENANT));
    }

    #[test]
    fn mismatched_tenant_is_rejected_on_fetch_and_changes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let source = fake_source(signed_manifest(NOW, -0.0412));

        let err = poll_threshold_once(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            Some("tenant-other"),
            NOW,
        )
        .expect_err("a manifest minted for another tenant must not apply");
        assert!(format!("{err:#}").contains("tenant"), "{err:#}");
        assert!(!threshold_manifest_path(dir.path()).exists());
        assert!(!threshold_watermark_path(dir.path()).exists());

        // Through the sync step: the threshold in force is kept, nothing is persisted.
        let mut active = None;
        let act = sync_threshold_step(
            &source,
            dir.path(),
            FAMILY,
            VERSION,
            Some("tenant-other"),
            NOW,
            &mut active,
        );
        assert_eq!(act, SyncAction::Keep);
        assert_eq!(active, None);
        assert!(!threshold_manifest_path(dir.path()).exists());
    }

    #[test]
    fn mismatched_tenant_is_rejected_on_cached_load() {
        let dir = tempfile::tempdir().unwrap();
        // Cached while the host was unpinned (or pinned to the matching tenant).
        let source = fake_source(signed_manifest(NOW, -0.0412));
        poll_threshold_once(&source, dir.path(), FAMILY, VERSION, Some(TENANT), NOW).unwrap();
        assert!(
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, Some(TENANT), NOW + 60)
                .is_some()
        );

        assert!(
            load_verified_cached_manifest(
                dir.path(),
                FAMILY,
                VERSION,
                Some("tenant-other"),
                NOW + 60
            )
            .is_none(),
            "a cached manifest for another tenant must not be applied at startup"
        );
    }

    #[test]
    fn no_known_tenant_keeps_the_behaviour_before_the_pin() {
        let dir = tempfile::tempdir().unwrap();
        let source = fake_source(signed_manifest(NOW, -0.0412));

        // Live fetch: accepted whatever tenant the manifest names.
        let outcome = poll_threshold_once(&source, dir.path(), FAMILY, VERSION, None, NOW).unwrap();
        assert!(matches!(outcome, ThresholdOutcome::Applied { .. }));
        assert!(
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, None, NOW + 60).is_some()
        );

        // A legacy v1 manifest (no tenant in it) from a server that predates the field.
        let dir = tempfile::tempdir().unwrap();
        let mut manifest = signed_manifest(NOW, -0.0412);
        manifest.schema_version = updater::ml_threshold::ML_THRESHOLD_LEGACY_SCHEMA_VERSION;
        manifest.tenant_id = None;
        manifest.sign(&updater::key::test_snapshot_key_pair());
        let source = fake_source(manifest);
        assert!(matches!(
            poll_threshold_once(&source, dir.path(), FAMILY, VERSION, None, NOW).unwrap(),
            ThresholdOutcome::Applied { .. }
        ));
        assert!(
            load_verified_cached_manifest(dir.path(), FAMILY, VERSION, None, NOW + 60).is_some()
        );
    }
}
