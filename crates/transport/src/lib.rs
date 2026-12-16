//! # transport
//!
//! Agent ↔ control-plane communication: mTLS channel, enrollment, store-and-forward
//! event upload with backpressure, policy and content download, heartbeat.
//!
//! ## Architecture
//!
//! Transport is the bridge between the on-device collection/detection stack and the
//! control plane. It drains the `store::EventSpool`, uploads events to the server,
//! sends periodic heartbeats, and downloads policy updates.
//!
//! ```text
//! ┌─────────────┐     ┌─────────────┐     ┌─────────────┐
//! │ Sensors     │────►│ DetectionSink│────►│ EventSpool  │
//! └─────────────┘     └─────────────┘     └──────┬──────┘
//!                                                │
//!                                                ▼
//!                                        ┌───────────────┐
//!                                        │  Transport    │
//!                                        │  - drain      │
//!                                        │  - upload     │
//!                                        │  - heartbeat  │
//!                                        └───────┬───────┘
//!                                                │ mTLS
//!                                                ▼
//!                                        ┌───────────────┐
//!                                        │    Server     │
//!                                        └───────────────┘
//! ```
//!
//! ## Graceful Degradation
//!
//! Transport never blocks the agent. When the server is unreachable:
//! - Events continue to spool locally (up to the byte cap)
//! - Retry with exponential backoff
//! - Flush accumulated events on reconnect
//!
//! ## At-least-once Delivery
//!
//! Uses the two-phase drain/ack protocol from `store::EventSpool`:
//! 1. `drain_oldest()` returns events and marks segment as in-flight
//! 2. Upload to server
//! 3. `ack()` deletes segment only after successful upload
//! 4. On crash before ack, segment is re-delivered on restart

// The heartbeat test spells the whole beacon out in one `json!`, which outgrows the default 128.
#![cfg_attr(test, recursion_limit = "256")]

mod client;
mod config;
mod detection_upload;
mod enrollment;
mod error;
mod event_limit;
mod upload;

pub use client::TransportClient;
pub use config::TransportConfig;
pub use detection_upload::{
    DetectionDrain, DetectionUploader, MAX_DETECTION_BODY_BYTES, QueuedDetection,
    fit_detection_to_limit,
};
pub use enrollment::{
    EnrollmentKeyMaterial, EnrollmentResponse, RenewalResponse, generate_enrollment_key_material,
};
pub use error::{Result, TransportError};
pub use upload::{EventDrain, EventUploader, UploadLoop, UploadStep};

/// Default server endpoint for event ingestion.
pub const DEFAULT_INGEST_ENDPOINT: &str = "/api/v1/ingest/events";

/// Default server endpoint for structured detection ingestion.
pub const DEFAULT_DETECTION_ENDPOINT: &str = "/api/ingest/detection";

/// Default server endpoint for heartbeat: `server/app/api/ingest/heartbeat/route.ts`,
/// behind nginx's `location /api/ingest/` mTLS gate. It used to carry a `/v1`
/// prefix that no route served, so the server's middleware redirected every
/// beacon to `/login` and `lastSeen` never moved (#317 review).
pub const DEFAULT_HEARTBEAT_ENDPOINT: &str = "/api/ingest/heartbeat";

/// Default server endpoint where an agent registers the hashes of its decoy credentials
/// (issue #81): `server/app/api/ingest/decoy/route.ts`, behind nginx's `/api/ingest/` mTLS gate.
pub const DEFAULT_DECOY_ENDPOINT: &str = "/api/ingest/decoy";

/// Default retry backoff base (doubles on each retry, capped).
pub const DEFAULT_RETRY_BASE_MS: u64 = 1000;

/// Maximum retry backoff.
pub const DEFAULT_RETRY_MAX_MS: u64 = 60_000;

/// Default upload batch size (events per request).
pub const DEFAULT_BATCH_SIZE: usize = 100;

/// Default number of consecutive server-side rejections (5xx) on the same
/// in-flight segment before it is skipped to restore forward progress.
/// Mirrors `store::EventSpool`'s suggested `MAX_DRAIN_ATTEMPTS` — `store` and
/// `transport` are both leaf crates and may not depend on each other, so the
/// value is duplicated by convention rather than shared by import.
pub const DEFAULT_MAX_DRAIN_ATTEMPTS: u32 = 5;

/// Default number of consecutive pure connectivity failures (DNS, connection
/// refused, timeout) on the same in-flight segment before it is skipped.
/// Deliberately much larger than [`DEFAULT_MAX_DRAIN_ATTEMPTS`] (issue #394):
/// a 5xx is evidence the segment itself is poison, but a connectivity error
/// means the server was never reached at all, so it's equally consistent
/// with a brief blip (VPN reconnect, DNS hiccup, a routine ingest restart) as
/// with a real outage. At the capped 60s backoff, 20 attempts is roughly a
/// 15-minute allowance before the segment is given up on.
///
/// During a genuine extended outage, skipping doesn't restore forward
/// progress the way it does for a poison segment — the next segment fails
/// exactly the same way — so this budget mainly guards against a segment
/// that is itself the cause of the network error (e.g. one large enough to
/// always time out). In the ordinary long-outage case, expect the uploader
/// to drop one segment roughly every 15 minutes by design; don't read that
/// as "the server rejected data" (Jean's #414 review).
pub const DEFAULT_MAX_NETWORK_DRAIN_ATTEMPTS: u32 = 20;
