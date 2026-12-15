//! Transport configuration.

use std::{path::PathBuf, time::Duration};

use crate::{
    DEFAULT_BATCH_SIZE, DEFAULT_DECOY_ENDPOINT, DEFAULT_DETECTION_ENDPOINT,
    DEFAULT_HEARTBEAT_ENDPOINT, DEFAULT_INGEST_ENDPOINT, DEFAULT_MAX_DRAIN_ATTEMPTS,
    DEFAULT_MAX_NETWORK_DRAIN_ATTEMPTS, DEFAULT_RETRY_BASE_MS, DEFAULT_RETRY_MAX_MS,
};

/// Configuration for the transport layer.
#[derive(Debug, Clone)]
pub struct TransportConfig {
    /// Base URL of the control plane (e.g., `https://api.synthaea.example.com`).
    pub server_url: String,

    /// Path to the client certificate (PEM format).
    pub client_cert_path: Option<PathBuf>,

    /// Path to the client private key (PEM format).
    pub client_key_path: Option<PathBuf>,

    /// Path to a PEM bundle of the CA(s) that sign the control plane's server
    /// certificate. When set, **only** these roots are trusted (the control plane
    /// is pinned to its own CA, #658); when unset, the built-in public roots apply.
    pub ca_cert_path: Option<PathBuf>,

    /// Agent ID (assigned during enrollment).
    pub agent_id: Option<String>,

    /// Endpoint for event ingestion.
    pub ingest_endpoint: String,

    /// Endpoint for structured detection ingestion.
    pub detection_endpoint: String,

    /// Endpoint for heartbeat.
    pub heartbeat_endpoint: String,
    /// Path where decoy credential hashes are registered (issue #81).
    pub decoy_endpoint: String,

    /// Maximum events per upload request.
    pub batch_size: usize,

    /// Base retry delay (doubles on each retry).
    pub retry_base: Duration,

    /// Maximum retry delay.
    pub retry_max: Duration,

    /// Request timeout.
    pub request_timeout: Duration,

    /// Interval between heartbeats. **Not wired**: nothing in the agent reads this field. The
    /// beacon's cadence is `HealthCollectorConfig::interval` in `agent::health` (30 s by default);
    /// changing this value changes nothing. Left in place rather
    /// than removed so that no existing configuration that sets it is refused (#62).
    pub heartbeat_interval: Duration,

    /// Consecutive server-side rejections (5xx) on the same in-flight segment
    /// before it is skipped so newer segments can flow again.
    pub max_drain_attempts: u32,

    /// Consecutive pure connectivity failures (DNS, connection refused,
    /// timeout) on the same in-flight segment before it is skipped. Kept
    /// separate from [`Self::max_drain_attempts`] (issue #394): a connectivity
    /// blip means the server was never reached, so it deserves a longer
    /// allowance than a segment the server actively rejected.
    pub max_network_drain_attempts: u32,

    /// The `User-Agent` header the agent sends. `None` leaves the HTTP
    /// client's own default: the name the agent goes by is the caller's
    /// identity to choose (#596), not this crate's.
    pub user_agent: Option<String>,
}

impl Default for TransportConfig {
    fn default() -> Self {
        Self {
            server_url: String::new(),
            client_cert_path: None,
            client_key_path: None,
            ca_cert_path: None,
            agent_id: None,
            ingest_endpoint: DEFAULT_INGEST_ENDPOINT.to_string(),
            detection_endpoint: DEFAULT_DETECTION_ENDPOINT.to_string(),
            heartbeat_endpoint: DEFAULT_HEARTBEAT_ENDPOINT.to_string(),
            decoy_endpoint: DEFAULT_DECOY_ENDPOINT.to_string(),
            batch_size: DEFAULT_BATCH_SIZE,
            retry_base: Duration::from_millis(DEFAULT_RETRY_BASE_MS),
            retry_max: Duration::from_millis(DEFAULT_RETRY_MAX_MS),
            request_timeout: Duration::from_secs(30),
            heartbeat_interval: Duration::from_secs(30),
            max_drain_attempts: DEFAULT_MAX_DRAIN_ATTEMPTS,
            max_network_drain_attempts: DEFAULT_MAX_NETWORK_DRAIN_ATTEMPTS,
            user_agent: None,
        }
    }
}

impl TransportConfig {
    /// Creates a new configuration with the given server URL.
    #[must_use]
    pub fn new(server_url: impl Into<String>) -> Self {
        Self {
            server_url: server_url.into(),
            ..Default::default()
        }
    }

    /// Sets the client certificate and key paths for mTLS.
    #[must_use]
    pub fn with_client_cert(mut self, cert_path: PathBuf, key_path: PathBuf) -> Self {
        self.client_cert_path = Some(cert_path);
        self.client_key_path = Some(key_path);
        self
    }

    /// Trusts only the CA(s) in this PEM bundle for the control plane's server
    /// certificate, instead of the built-in public roots (#658).
    #[must_use]
    pub fn with_ca_cert(mut self, ca_cert_path: PathBuf) -> Self {
        self.ca_cert_path = Some(ca_cert_path);
        self
    }

    /// Sets the `User-Agent` header.
    #[must_use]
    pub fn with_user_agent(mut self, user_agent: impl Into<String>) -> Self {
        self.user_agent = Some(user_agent.into());
        self
    }

    /// Sets the agent ID.
    #[must_use]
    pub fn with_agent_id(mut self, agent_id: impl Into<String>) -> Self {
        self.agent_id = Some(agent_id.into());
        self
    }

    /// Returns the full URL for the ingest endpoint.
    #[must_use]
    pub fn ingest_url(&self) -> String {
        format!("{}{}", self.server_url, self.ingest_endpoint)
    }

    /// Returns the full URL for structured detection ingestion.
    #[must_use]
    pub fn detection_url(&self) -> String {
        format!("{}{}", self.server_url, self.detection_endpoint)
    }

    /// Returns the full URL for the heartbeat endpoint.
    #[must_use]
    pub fn heartbeat_url(&self) -> String {
        format!("{}{}", self.server_url, self.heartbeat_endpoint)
    }

    /// Returns the full URL for decoy credential registration.
    #[must_use]
    pub fn decoy_url(&self) -> String {
        format!("{}{}", self.server_url, self.decoy_endpoint)
    }

    /// Returns the full URL for the content manifest endpoint for `ring`
    /// (issue #30/#73).
    #[must_use]
    pub fn content_manifest_url(&self, ring: &str) -> String {
        format!("{}/api/content/manifest/{ring}", self.server_url)
    }

    /// Returns the base URL for the content artifact download endpoint
    /// (issue #30/#73's download/apply slice). `path` and
    /// `sha256` are query parameters a caller adds via
    /// [`crate::TransportClient::get_bytes`], not baked in here — that's
    /// where percent-encoding of the (attacker-influenced-until-verified)
    /// `path` value actually happens.
    #[must_use]
    pub fn content_artifact_url(&self) -> String {
        format!("{}/api/content/artifact", self.server_url)
    }

    /// Returns the full URL for the signed common-set snapshot manifest. Like the
    /// release manifest it carries no path parameter: the tenant is the agent's mTLS identity's.
    #[must_use]
    pub fn snapshot_manifest_url(&self) -> String {
        format!("{}/api/snapshot/manifest", self.server_url)
    }

    /// Returns the base URL for the common-set snapshot artifact; a caller adds the
    /// expected `sha256` as a query parameter via [`crate::TransportClient::get_bytes`].
    #[must_use]
    pub fn snapshot_artifact_url(&self) -> String {
        format!("{}/api/snapshot/artifact", self.server_url)
    }

    /// Returns the full URL for uploading benign per-process ML correlation score samples.
    #[must_use]
    pub fn ml_scores_url(&self) -> String {
        format!("{}/api/ml/scores", self.server_url)
    }

    /// Returns the full URL for fetching the tenant's signed per-site ML threshold manifest.
    #[must_use]
    pub fn ml_threshold_url(&self, model_family: &str, model_version: &str) -> String {
        format!(
            "{}/api/ml/threshold?model_family={model_family}&model_version={model_version}",
            self.server_url
        )
    }

    /// Returns the full URL for the signed binary-release manifest endpoint
    /// (issue #30's update trigger). Unlike the content manifest it
    /// carries no ring in the path: which release an agent is offered is the
    /// server's call, made from the agent's mTLS identity.
    #[must_use]
    pub fn release_manifest_url(&self) -> String {
        format!("{}/api/release/manifest", self.server_url)
    }

    /// Returns the full URL of the key-rotation manifest the control plane offers this agent
    ///: a manifest signed by the offline `recovery` key, or 404 when none is pending.
    /// The control-plane side is a separate slice; the agent verifies whatever it is given.
    #[must_use]
    pub fn key_rotation_url(&self) -> String {
        format!("{}/api/release/key-rotation", self.server_url)
    }

    /// Returns the base URL for the release artifact download endpoint. The
    /// `release_version`, `path` and `sha256` query parameters are added by the
    /// caller through [`crate::TransportClient::get_bytes`], which percent-encodes
    /// them (`path` is attacker-influenced until the signature is verified).
    #[must_use]
    pub fn release_artifact_url(&self) -> String {
        format!("{}/api/release/artifact", self.server_url)
    }

    /// Returns true if mTLS client certificates are configured.
    #[must_use]
    pub fn has_client_cert(&self) -> bool {
        self.client_cert_path.is_some() && self.client_key_path.is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn release_urls_hang_off_the_server_url_and_carry_no_ring() {
        let config = TransportConfig::new("https://edr.example.com");
        assert_eq!(
            config.release_manifest_url(),
            "https://edr.example.com/api/release/manifest"
        );
        assert_eq!(
            config.release_artifact_url(),
            "https://edr.example.com/api/release/artifact"
        );
    }

    #[test]
    fn the_snapshot_urls_carry_no_tenant_and_no_ring() {
        let config = TransportConfig::new("https://edr.example.com");
        assert_eq!(
            config.snapshot_manifest_url(),
            "https://edr.example.com/api/snapshot/manifest"
        );
        assert_eq!(
            config.snapshot_artifact_url(),
            "https://edr.example.com/api/snapshot/artifact"
        );
    }
}
