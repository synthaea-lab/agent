//! Signed per-site ML threshold manifest (`ml-site-threshold`): delivered by
//! `GET /api/ml/threshold` on the control plane and verified against the embedded
//! `snapshot` Ed25519 key (`SNAPSHOT_PUBLIC_KEY`).
//!
//! Mirrors `server/lib/content/ml-site-calibration.ts`: canonical bytes are
//! 2-space-indented JSON with alphabetically sorted keys, `signature` forced to `""`,
//! and integer-valued floats serialized without a trailing `.0` (matching ECMAScript
//! `JSON.stringify`). The Ed25519 signature is standard Base64.

use ring::signature::{self, Ed25519KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};

use crate::{
    error::UpdaterError,
    key::SNAPSHOT_PUBLIC_KEY,
    snapshot::{CLOCK_SKEW_TOLERANCE_SECS, is_expired},
};

/// Current `schema_version` for tenant-bound per-site ML threshold manifests.
pub const ML_THRESHOLD_SCHEMA_VERSION: u32 = 2;

/// Legacy `schema_version` accepted during rolling upgrades (no `tenant_id` field).
pub const ML_THRESHOLD_LEGACY_SCHEMA_VERSION: u32 = 1;

/// Only manifest `kind` accepted for per-site ML threshold manifests.
pub const KIND_ML_SITE_THRESHOLD: &str = "ml-site-threshold";

/// Maximum age before a cached per-site threshold is treated as expired and ignored
/// (matches the control plane's 14-day rolling sample window).
pub const DEFAULT_ML_THRESHOLD_MAX_AGE_SECS: u64 = 14 * 24 * 60 * 60;

/// Hard safety bounds on a remote threshold so a compromised or miscalibrated batch
/// cannot blind or flood the correlation scorer (mirrors `DEFAULT_SITE_CALIBRATION_PARAMS`).
pub const MIN_SAFE_THRESHOLD: f64 = -0.5;
/// Upper safety bound on a remote threshold.
pub const MAX_SAFE_THRESHOLD: f64 = 0.25;

/// Signed per-site ML threshold manifest delivered by the control plane.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SiteCalibrationManifest {
    /// Estimated benign scored processes per endpoint per day.
    pub benign_baseline_rate: f64,
    /// Unix seconds when calibration was computed.
    pub calibrated_at: u64,
    /// Target false positives per endpoint per day.
    pub fp_budget_per_endpoint_day: f64,
    /// Distinct reporting hosts included in calibration.
    pub hosts_covered: u64,
    /// Must be [`KIND_ML_SITE_THRESHOLD`].
    pub kind: String,
    /// Correlation model family this threshold applies to.
    pub model_family: String,
    /// Correlation model version this threshold applies to.
    pub model_version: String,
    /// Distinct benign process incarnations included in calibration.
    pub process_count: u64,
    /// Must equal [`ML_THRESHOLD_SCHEMA_VERSION`].
    pub schema_version: u32,
    /// Standard Base64 Ed25519 signature over [`Self::canonical_bytes`].
    pub signature: String,
    /// Tenant this threshold was calibrated for (required on `schema_version == 2`, absent on v1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    /// Decision-style threshold: scores strictly below this value are anomalous.
    pub threshold: f64,
}

impl SiteCalibrationManifest {
    /// Canonical UTF-8 JSON bytes signed by `server/lib/content/ml-site-calibration.ts`:
    /// keys sorted alphabetically, 2-space pretty-printed, `signature` forced to `""`,
    /// and integral floats formatted without `.0` to match `JSON.stringify`.
    ///
    /// # Panics
    ///
    /// Never panics: every field in the canonical map is a JSON string, integer, or finite
    /// number that `serde_json` always serializes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut map = Map::new();
        map.insert(
            "benign_baseline_rate".into(),
            json_number_js(self.benign_baseline_rate),
        );
        map.insert("calibrated_at".into(), Value::from(self.calibrated_at));
        map.insert(
            "fp_budget_per_endpoint_day".into(),
            json_number_js(self.fp_budget_per_endpoint_day),
        );
        map.insert("hosts_covered".into(), Value::from(self.hosts_covered));
        map.insert("kind".into(), Value::from(self.kind.as_str()));
        map.insert(
            "model_family".into(),
            Value::from(self.model_family.as_str()),
        );
        map.insert(
            "model_version".into(),
            Value::from(self.model_version.as_str()),
        );
        map.insert("process_count".into(), Value::from(self.process_count));
        map.insert("schema_version".into(), Value::from(self.schema_version));
        map.insert("signature".into(), Value::from(""));
        if let Some(ref tenant_id) = self.tenant_id {
            map.insert("tenant_id".into(), Value::from(tenant_id.as_str()));
        }
        map.insert("threshold".into(), json_number_js(self.threshold));
        serde_json::to_vec_pretty(&Value::Object(map))
            .expect("canonical ML threshold manifest is always serializable")
    }

    /// Signs in place with `key_pair` using standard Base64, matching the control plane.
    pub fn sign(&mut self, key_pair: &Ed25519KeyPair) {
        self.signature.clear();
        let sig = key_pair.sign(&self.canonical_bytes());
        self.signature = base64_encode(sig.as_ref());
    }

    /// Verifies `schema_version`, `kind`, semantic bounds, and the Ed25519 signature
    /// against [`SNAPSHOT_PUBLIC_KEY`].
    ///
    /// # Errors
    ///
    /// Returns [`UpdaterError`] when any field is unsupported/out of bounds, the key is
    /// unprovisioned, or the Ed25519 signature fails verification.
    pub fn verify_signature(&self) -> Result<(), UpdaterError> {
        self.verify_signature_with(SNAPSHOT_PUBLIC_KEY.as_ref())
    }

    /// Verifies the manifest against an explicit 32-byte Ed25519 public key.
    ///
    /// # Errors
    ///
    /// Same as [`Self::verify_signature`].
    pub fn verify_signature_with(&self, key: Option<&[u8; 32]>) -> Result<(), UpdaterError> {
        if self.schema_version != ML_THRESHOLD_SCHEMA_VERSION
            && self.schema_version != ML_THRESHOLD_LEGACY_SCHEMA_VERSION
        {
            return Err(UpdaterError::SchemaVersionUnsupported {
                found: self.schema_version,
                expected: ML_THRESHOLD_SCHEMA_VERSION,
            });
        }
        if self.kind != KIND_ML_SITE_THRESHOLD {
            return Err(UpdaterError::SnapshotKindUnsupported {
                found: self.kind.clone(),
            });
        }
        self.validate_semantics()?;

        let key = key.ok_or(UpdaterError::SigningKeyUnprovisioned)?;
        let sig_bytes = base64_decode(&self.signature).ok_or(UpdaterError::SignatureInvalid)?;
        if sig_bytes.len() != 64 {
            return Err(UpdaterError::SignatureInvalid);
        }
        UnparsedPublicKey::new(&signature::ED25519, key.as_slice())
            .verify(&self.canonical_bytes(), &sig_bytes)
            .map_err(|_| UpdaterError::SignatureInvalid)
    }

    /// Ensures the manifest targets the expected model family and version.
    ///
    /// # Errors
    ///
    /// Returns [`UpdaterError::SiteThresholdInvalid`] on mismatch.
    pub fn check_model(
        &self,
        expected_family: &str,
        expected_version: &str,
    ) -> Result<(), UpdaterError> {
        if self.model_family != expected_family || self.model_version != expected_version {
            return Err(UpdaterError::SiteThresholdInvalid(
                "manifest model_family/model_version does not match active scorer",
            ));
        }
        Ok(())
    }

    /// Ensures a `schema_version == 2` manifest targets `expected_tenant` (anti-cross-tenant replay).
    /// Legacy v1 manifests carry no `tenant_id` and pass only when accepted during rolling upgrades.
    ///
    /// # Errors
    ///
    /// Returns [`UpdaterError::SiteThresholdInvalid`] when a v2 manifest is missing or mismatches
    /// `expected_tenant`.
    pub fn check_tenant(&self, expected_tenant: &str) -> Result<(), UpdaterError> {
        if self.schema_version == ML_THRESHOLD_SCHEMA_VERSION
            && self.tenant_id.as_deref() != Some(expected_tenant)
        {
            return Err(UpdaterError::SiteThresholdInvalid(
                "manifest tenant_id does not match enrolled tenant",
            ));
        }
        Ok(())
    }

    /// Checks monotonicity against `in_force` and rejects timestamps beyond clock-skew tolerance.
    ///
    /// # Errors
    ///
    /// Returns [`UpdaterError::SnapshotNotNewer`] or [`UpdaterError::SnapshotFromFuture`].
    pub fn check_freshness(&self, in_force: Option<u64>, now: u64) -> Result<(), UpdaterError> {
        if let Some(current) = in_force
            && self.calibrated_at <= current
        {
            return Err(UpdaterError::SnapshotNotNewer {
                offered: self.calibrated_at,
                current,
            });
        }
        if self.calibrated_at > now.saturating_add(CLOCK_SKEW_TOLERANCE_SECS) {
            return Err(UpdaterError::SnapshotFromFuture {
                built_at: self.calibrated_at,
                now,
            });
        }
        Ok(())
    }

    /// Returns `true` when `calibrated_at` is older than `max_age_secs` relative to `now`.
    #[must_use]
    pub fn is_expired(&self, now: u64, max_age_secs: u64) -> bool {
        is_expired(self.calibrated_at, now, max_age_secs)
    }

    fn validate_semantics(&self) -> Result<(), UpdaterError> {
        if self.schema_version == ML_THRESHOLD_SCHEMA_VERSION {
            match self.tenant_id.as_deref() {
                Some(t) if !t.is_empty() => {}
                _ => {
                    return Err(UpdaterError::SiteThresholdInvalid(
                        "schema_version 2 manifest requires non-empty tenant_id",
                    ));
                }
            }
        } else if self.tenant_id.is_some() {
            return Err(UpdaterError::SiteThresholdInvalid(
                "legacy schema_version 1 manifest must not carry tenant_id",
            ));
        }
        if self.model_family.is_empty() || self.model_version.is_empty() {
            return Err(UpdaterError::SiteThresholdInvalid(
                "empty model_family or model_version",
            ));
        }
        if !self.threshold.is_finite()
            || self.threshold < MIN_SAFE_THRESHOLD
            || self.threshold > MAX_SAFE_THRESHOLD
        {
            return Err(UpdaterError::SiteThresholdInvalid(
                "threshold outside safety bounds",
            ));
        }
        if !self.fp_budget_per_endpoint_day.is_finite()
            || self.fp_budget_per_endpoint_day <= 0.0
            || !self.benign_baseline_rate.is_finite()
            || self.benign_baseline_rate <= 0.0
        {
            return Err(UpdaterError::SiteThresholdInvalid(
                "non-positive calibration rate",
            ));
        }
        if self.process_count == 0 || self.hosts_covered == 0 {
            return Err(UpdaterError::SiteThresholdInvalid(
                "zero process_count or hosts_covered",
            ));
        }
        Ok(())
    }
}

/// Formats an `f64` as a JSON number matching ECMAScript `JSON.stringify`: integral values
/// within the exact integer range serialize without `.0` (`5.0` -> `5`, `1000.0` -> `1000`).
fn json_number_js(v: f64) -> Value {
    const MAX_SAFE_INT: f64 = 9_007_199_254_740_991.0; // 2^53 - 1
    if v.is_finite() && v.fract() == 0.0 && v.abs() <= MAX_SAFE_INT {
        #[allow(clippy::cast_possible_truncation)]
        let int_val = v as i64;
        return Value::Number(Number::from(int_val));
    }
    Number::from_f64(v).map_or(Value::Null, Value::Number)
}

const B64_ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(B64_ALPHABET[((n >> 18) & 0x3f) as usize] as char);
        out.push(B64_ALPHABET[((n >> 12) & 0x3f) as usize] as char);
        out.push(if chunk.len() > 1 {
            B64_ALPHABET[((n >> 6) & 0x3f) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64_ALPHABET[(n & 0x3f) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn base64_val(b: u8) -> Option<u8> {
    match b {
        b'A'..=b'Z' => Some(b - b'A'),
        b'a'..=b'z' => Some(b - b'a' + 26),
        b'0'..=b'9' => Some(b - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn base64_decode(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);
    let (chunks, _) = bytes.as_chunks::<4>();
    for (idx, chunk) in chunks.iter().enumerate() {
        let is_last = (idx + 1) * 4 == bytes.len();
        let a = u32::from(base64_val(chunk[0])?);
        let b = u32::from(base64_val(chunk[1])?);
        let pad2 = chunk[2] == b'=';
        let pad3 = chunk[3] == b'=';
        if (pad2 || pad3) && !is_last {
            return None;
        }
        if pad2 && !pad3 {
            return None;
        }
        let c = if pad2 {
            0
        } else {
            u32::from(base64_val(chunk[2])?)
        };
        let d = if pad3 {
            0
        } else {
            u32::from(base64_val(chunk[3])?)
        };
        let n = (a << 18) | (b << 12) | (c << 6) | d;
        out.push(((n >> 16) & 0xff) as u8);
        if !pad2 {
            out.push(((n >> 8) & 0xff) as u8);
        }
        if !pad3 {
            out.push((n & 0xff) as u8);
        }
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::key::test_snapshot_key_pair;

    const NOW: u64 = 1_797_336_000;

    fn sample_manifest(calibrated_at: u64) -> SiteCalibrationManifest {
        let mut m = SiteCalibrationManifest {
            benign_baseline_rate: 1000.0,
            calibrated_at,
            fp_budget_per_endpoint_day: 5.0,
            hosts_covered: 3,
            kind: KIND_ML_SITE_THRESHOLD.into(),
            model_family: "correlation-gbm-linux".into(),
            model_version: "0.3.0".into(),
            process_count: 1200,
            schema_version: ML_THRESHOLD_SCHEMA_VERSION,
            signature: String::new(),
            tenant_id: Some("tenant-alpha".into()),
            threshold: -0.0412,
        };
        m.sign(&test_snapshot_key_pair());
        m
    }

    #[test]
    fn canonical_bytes_match_javascript_json_stringify_exact_format() {
        let m = sample_manifest(NOW);
        let text = String::from_utf8(m.canonical_bytes()).unwrap();
        let expected = concat!(
            "{\n",
            "  \"benign_baseline_rate\": 1000,\n",
            "  \"calibrated_at\": 1797336000,\n",
            "  \"fp_budget_per_endpoint_day\": 5,\n",
            "  \"hosts_covered\": 3,\n",
            "  \"kind\": \"ml-site-threshold\",\n",
            "  \"model_family\": \"correlation-gbm-linux\",\n",
            "  \"model_version\": \"0.3.0\",\n",
            "  \"process_count\": 1200,\n",
            "  \"schema_version\": 2,\n",
            "  \"signature\": \"\",\n",
            "  \"tenant_id\": \"tenant-alpha\",\n",
            "  \"threshold\": -0.0412\n",
            "}"
        );
        assert_eq!(text, expected);
    }

    #[test]
    fn v2_enforces_tenant_id_and_v1_remains_verifiable_for_rolling_upgrades() {
        let key_pair = test_snapshot_key_pair();
        let pub_key: [u8; 32] = ring::signature::KeyPair::public_key(&key_pair)
            .as_ref()
            .try_into()
            .unwrap();

        let v2 = sample_manifest(NOW);
        v2.verify_signature_with(Some(&pub_key)).unwrap();
        v2.check_tenant("tenant-alpha").unwrap();
        assert!(v2.check_tenant("tenant-beta").is_err());

        // Tampering with tenant_id invalidates the signature.
        let mut tampered = v2.clone();
        tampered.tenant_id = Some("tenant-beta".into());
        assert!(tampered.verify_signature_with(Some(&pub_key)).is_err());

        // Missing tenant_id on v2 fails closed.
        let mut missing_tenant = v2;
        missing_tenant.tenant_id = None;
        missing_tenant.sign(&key_pair);
        assert!(
            missing_tenant
                .verify_signature_with(Some(&pub_key))
                .is_err()
        );

        // Legacy v1 manifest (no tenant_id) still verifies cleanly.
        let mut v1 = SiteCalibrationManifest {
            benign_baseline_rate: 1000.0,
            calibrated_at: NOW,
            fp_budget_per_endpoint_day: 5.0,
            hosts_covered: 3,
            kind: KIND_ML_SITE_THRESHOLD.into(),
            model_family: "correlation-gbm-linux".into(),
            model_version: "0.2.0".into(),
            process_count: 1200,
            schema_version: ML_THRESHOLD_LEGACY_SCHEMA_VERSION,
            signature: String::new(),
            tenant_id: None,
            threshold: -0.025,
        };
        v1.sign(&key_pair);
        v1.verify_signature_with(Some(&pub_key)).unwrap();
    }

    #[test]
    fn signed_manifest_verifies_and_rejects_tampering() {
        let m = sample_manifest(NOW);
        m.verify_signature().unwrap();
        m.check_model("correlation-gbm-linux", "0.3.0").unwrap();
        m.check_freshness(None, NOW).unwrap();
        m.check_freshness(Some(NOW - 1), NOW).unwrap();

        let mut tampered = m.clone();
        tampered.threshold = -0.05;
        assert!(matches!(
            tampered.verify_signature(),
            Err(UpdaterError::SignatureInvalid)
        ));

        let mut wrong_key = m.clone();
        wrong_key.sign(&crate::key::test_key_pair());
        assert!(matches!(
            wrong_key.verify_signature(),
            Err(UpdaterError::SignatureInvalid)
        ));
    }

    #[test]
    fn rejects_out_of_bounds_threshold_and_stale_or_future_timestamps() {
        let mut oob = sample_manifest(NOW);
        oob.threshold = -0.9;
        oob.sign(&test_snapshot_key_pair());
        assert!(matches!(
            oob.verify_signature(),
            Err(UpdaterError::SiteThresholdInvalid(_))
        ));

        let m = sample_manifest(NOW);
        assert!(matches!(
            m.check_freshness(Some(NOW), NOW),
            Err(UpdaterError::SnapshotNotNewer { .. })
        ));
        assert!(matches!(
            sample_manifest(NOW + CLOCK_SKEW_TOLERANCE_SECS + 1).check_freshness(None, NOW),
            Err(UpdaterError::SnapshotFromFuture { .. })
        ));
        assert!(m.is_expired(
            NOW + DEFAULT_ML_THRESHOLD_MAX_AGE_SECS + 1,
            DEFAULT_ML_THRESHOLD_MAX_AGE_SECS
        ));
        assert!(!m.is_expired(
            NOW + DEFAULT_ML_THRESHOLD_MAX_AGE_SECS,
            DEFAULT_ML_THRESHOLD_MAX_AGE_SECS
        ));
    }
}
