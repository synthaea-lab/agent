//! What the [`DetectionSink`](super::DetectionSink)'s enrichment worker does with an enriched
//! event: everything that needs the image's hash or signature, or is file I/O that must never
//! stall the capture thread (#126).

use std::sync::{Arc, Mutex};

use schema::{Event, detection::Detection};
use sinks::{JsonlWriter, alert_log::AlertLog};
use workers::sync::LockExt as _;

use super::{
    image_signature,
    rarity::{RarityStats, note_image_rarity, unix_now_secs},
    recording::{record_ioc_hit, record_rule_alert, spool_on_worker},
};
use crate::enrich_queue::EnrichQueue;

/// The state the enrichment worker shares with the sink, one handle each.
pub(super) struct EnrichmentWorker {
    pub(super) verdict: Arc<Mutex<verdict::VerdictEngine>>,
    pub(super) alert_log: Arc<AlertLog>,
    pub(super) detection_spool: Option<Arc<Mutex<store::EventSpool>>>,
    pub(super) ioc: Arc<intel::matcher::IocMatcher>,
    /// The worker learns an exec's hash after the capture thread correlated it, and feeds the
    /// rarity evidence back (#76).
    pub(super) correlator: Arc<Mutex<correlator::CorrelationEngine>>,
    pub(super) common_set: Arc<Mutex<Option<Arc<ml::features::common_set::CommonSetSnapshot>>>>,
    pub(super) rarity_stats: Arc<RarityStats>,
    pub(super) events_log: Option<JsonlWriter>,
    pub(super) event_spool: Option<Arc<Mutex<store::EventSpool>>>,
}

impl EnrichmentWorker {
    /// Spawns the enrichment thread, which runs this worker on every enriched event and
    /// spools the detections queued to it.
    pub(super) fn start(self) -> std::io::Result<EnrichQueue> {
        let detection_spool = self.detection_spool.clone();
        EnrichQueue::start_with_detections(
            enrich::Enricher::new(),
            move |event, gated| self.on_enriched(event, gated),
            move |detection| spool_on_worker(detection_spool.as_deref(), detection),
        )
    }

    fn on_enriched(&self, event: Event, gated: Option<rules::SignatureGatedAlert>) {
        if let Some(alert) = gated.and_then(|gated| gated.resolve(image_signature(&event))) {
            self.with_persistence(|persist| {
                record_rule_alert(&self.verdict, &self.alert_log, &event, &alert, persist);
            });
        }
        if let Event::Exec(exec) = &event {
            self.match_image_hash(&event, exec);
            note_image_rarity(
                &self.correlator,
                &self.common_set,
                &self.rarity_stats,
                exec,
                unix_now_secs(),
            );
        }
        self.write_redacted(event);
    }

    fn match_image_hash(&self, event: &Event, exec: &schema::ExecEvent) {
        if let Some(hit) = self
            .ioc
            .check_exec_image(exec.sha256.as_deref(), exec.meta.timestamp_ns)
        {
            self.with_persistence(|persist| {
                record_ioc_hit(&self.verdict, &self.alert_log, event, hit, persist);
            });
        }
    }

    /// Already on the worker: a finding is appended to the detection spool directly, with no
    /// trip through the queue.
    fn with_persistence(&self, record: impl FnOnce(Option<&dyn Fn(Detection)>)) {
        let persist = |detection| spool_on_worker(self.detection_spool.as_deref(), detection);
        record(
            self.detection_spool
                .as_ref()
                .map(|_| &persist as &dyn Fn(_)),
        );
    }

    fn write_redacted(&self, mut event: Event) {
        redact::event::redact_event(&mut event);
        if let Some(events_log) = &self.events_log {
            events_log.write(&event);
        }
        if let Some(spool) = &self.event_spool
            && let Err(e) = spool.lock_recovering().push(&event)
        {
            // Spool full is handled inside push (shed-oldest, counted);
            // reaching here is a real I/O failure — degrade to local-only.
            tracing::warn!(error = %e, "spool append failed — event stays local-only");
        }
    }
}
