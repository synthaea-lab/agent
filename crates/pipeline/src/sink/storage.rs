//! [`SinkStorage`]: what a [`DetectionSink`](super::DetectionSink) writes to and reads from.

use std::{
    path::PathBuf,
    sync::{Arc, Mutex},
};

/// The files, directories and spools a [`DetectionSink`](super::DetectionSink) is built on.
/// [`SinkStorage::new`] takes what every sink needs and leaves the optional outputs off; a
/// caller that has one sets its field by name, with struct update syntax:
/// `SinkStorage { detection_spool: Some(spool), ..SinkStorage::new(alerts, content, models) }`.
pub struct SinkStorage {
    /// The alert log (`alerts.ndjson`), appended to.
    pub alerts_path: PathBuf,
    /// The raw event log, written after redaction. `None`, the default and what the packaged
    /// service runs, writes no raw capture at all: it grows without bound and only labs and ML
    /// calibration want it (#559).
    pub events_path: Option<PathBuf>,
    /// The transport spool every redacted event is appended to (`run --server`); `None` when
    /// the agent runs standalone.
    pub event_spool: Option<Arc<Mutex<store::EventSpool>>>,
    /// The spool every structured finding is persisted to (`run --server`); `None` when the
    /// agent runs standalone.
    pub detection_spool: Option<Arc<Mutex<store::EventSpool>>>,
    /// Where `agent apply-content-manifest --content-dir` writes downloaded content (#30).
    /// Resolved once by the sink and reused by every later `reload_content`, so the two
    /// commands agree on one directory.
    pub content_dir: PathBuf,
    /// The ML model registry the correlation scorer loads from
    /// ([`model_root`](super::model_root)).
    pub model_root: PathBuf,
}

impl SinkStorage {
    /// Storage with the alert log, the content directory and the model registry, and none
    /// of the optional outputs: no raw event log and no spool.
    pub fn new(
        alerts_path: impl Into<PathBuf>,
        content_dir: impl Into<PathBuf>,
        model_root: impl Into<PathBuf>,
    ) -> Self {
        Self {
            alerts_path: alerts_path.into(),
            events_path: None,
            event_spool: None,
            detection_spool: None,
            content_dir: content_dir.into(),
            model_root: model_root.into(),
        }
    }
}
