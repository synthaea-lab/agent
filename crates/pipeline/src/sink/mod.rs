//! The agent's own `EventSink`s: `DetectionSink`, which runs every event through the
//! detection engines (rules, Sigma, IOC, YARA, deception canaries, the correlator and
//! the ML correlation scorer), fuses verdicts and records alerts, detections and
//! responses; and [`BaselineSink`] (in `baseline`), which stores the redacted exec
//! corpus used for ML training. Raw capture needs no sink of its own: it uses
//! `sinks::JsonlEventSink` directly.

use std::{
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

use schema::{Event, sensor::EventSink};
use sinks::{
    JsonlWriter,
    alert_log::{AlertLog, RECENT_ALERTS_CAPACITY},
};
use workers::sync::LockExt as _;

use crate::enrich_queue::EnrichQueue;

mod baseline;
mod canary;
mod content;
mod correlation;
mod enrichment_worker;
mod ml_throttle;
mod rarity;
mod recording;
mod response;
mod storage;
mod yara;

pub use baseline::BaselineSink;
pub use content::{MAX_COMMON_SET_BYTES, ReloadReport};
use content::{load_common_set, load_sigma_rules, resolve_content_root};
pub(crate) use correlation::correlator_case_id;
pub use correlation::model_root;
use enrichment_worker::EnrichmentWorker;
pub use rarity::RarityStats;
use recording::Finding;
use response::{DAMAGE_MANIFEST_MAX, ResponseCell};
pub use storage::SinkStorage;

use self::yara::start_yara;

/// Dispatches every event to the detection engines and the output sinks. `Mutex`
/// around the mutable state (`RuleState`) rather than no synchronization: the
/// `EventSink` trait requires `Send + Sync` and only exposes `&self`, to stay correct
/// if several sensors ever share one sink.
pub struct DetectionSink {
    rule_state: Mutex<rules::RuleState>,
    correlator: Arc<Mutex<correlator::CorrelationEngine>>,
    /// ML correlation scorer (issue #46 Phase 3, #47 Phase 2): scores behavior over
    /// the correlator window and feeds the Bayesian belief state. `None` when the
    /// model is unavailable (missing registry, load error) — the agent works without
    /// ML (hand-calibrated features still function). Bundled with its loaded
    /// `(model_family, model_version)` so `reload_content` swaps scorer and identity
    /// atomically.
    ml_scorer: Mutex<Option<correlation::LoadedMlScorer>>,
    /// How often the scorer runs for one process ([`ml_throttle`]): the model costs about
    /// 0.7 ms a run and runs on the capture thread.
    ml_throttle: Mutex<ml_throttle::MlThrottle>,
    /// Bounded per-incarnation deduplication set for standalone `ML_BEHAVIOR` detections:
    /// at most one analyst-facing ML alert per `(pid, generation)`.
    ml_alerted: Mutex<store::BoundedMap<(u32, Option<u64>), ()>>,
    /// Bounded per-incarnation minimum benign correlation score buffer reported periodically
    /// to `POST /api/ml/scores` for per-site threshold recalibration.
    ml_score_samples: Mutex<store::BoundedMap<(u32, Option<u64>), f32>>,
    /// Sigma rules from `<content_root>/rules/sigma` when the folder exists —
    /// otherwise the agent runs without a Sigma engine, and that is not an
    /// error (the load failure path IS an error: content present but
    /// broken). `Mutex`-wrapped (issue #30): `reload_content` swaps in a
    /// freshly loaded engine while the agent keeps running, the same reason
    /// every other mutable field on this struct is a `Mutex`.
    sigma: Mutex<Option<sigma::SigmaEngine>>,
    /// The fleet's common-set snapshot (issue #76) from
    /// `<content_root>/snapshots/common-set.bin`, or `None` while there is none: the
    /// "not in the common set" evidence is withheld without one. Swapped whole on
    /// `reload_content`, like the engines above, so a reader never sees a half-loaded
    /// filter. The enrichment worker reads it to judge an executed image's rarity
    /// ([`rarity::note_image_rarity`]).
    common_set: Arc<Mutex<Option<Arc<ml::features::common_set::CommonSetSnapshot>>>>,
    /// On-device IOC matching (#60) over `<content_root>/ioc/`: exec image hashes on the
    /// enrichment worker, connect destinations on the capture thread. Shared with the worker,
    /// which is the only place an exec's hash is known.
    ioc: Arc<intel::matcher::IocMatcher>,
    /// What tells the agent's own control-plane traffic from everything else (<https://github.com/synthaea-lab/agent/issues/47>).
    own_traffic: Arc<crate::own_traffic::OwnTraffic>,
    /// What became of the rarity judgements, for the health beacon.
    rarity_stats: Arc<RarityStats>,
    /// Tamper-class alerts raised since the agent started (a sensor confirmed silent, a shipped
    /// binary or its manifest that no longer verifies), for the health beacon (#863).
    tamper_events: AtomicU64,
    /// The single alert funnel (issue #388): alerts.ndjson + stderr + the
    /// in-memory recent-alerts buffer served to `cli detections`. Shared with
    /// the YARA scan worker and quarantine.
    alert_log: Arc<AlertLog>,
    /// Budgeted background content scanning; `None` when
    /// `<content_root>/rules/yara` is absent. `Mutex`-wrapped for the same
    /// reload reason as `sigma`.
    yara: Mutex<Option<(::yara::ScanQueue, usize)>>,
    /// Budgeted YARA scanning of one process's memory (#85), requested by a
    /// detection about that process (today the memfd-exec rule, T1620), never swept.
    /// `None` when `<content_root>/rules/yara` is absent, and until the caller provides a
    /// memory source (only the Linux wiring has one). `Mutex`-wrapped for the same reload
    /// reason as `yara`.
    memscan: Mutex<Option<::yara::MemoryScanQueue>>,
    /// How process memory is read, once [`Self::enable_memory_scanning`] provided it.
    memory_source: std::sync::OnceLock<Arc<dyn ::yara::MemorySource>>,
    /// Enrichment (hash + signature) and the high-volume raw-event logging, off the
    /// drain thread (issue #126). The capture thread runs detection in memory and
    /// hands the event here with a non-blocking send.
    enrich_queue: EnrichQueue,
    /// Structured findings are persisted on the enrichment worker. A full
    /// queue falls back to a direct append so overload does not silently drop
    /// a detection.
    detection_spool: Option<Arc<Mutex<store::EventSpool>>>,
    /// Liveness counter for the watchdog's heartbeat monitor (#102): incremented
    /// once `on_event` has fully processed an event, so `tamper::progress`'s
    /// writer thread can sample it and expose real forward progress — not just
    /// "the process is scheduled" — to `watchdog::supervise::HeartbeatMonitor`.
    /// See `progress_handle`.
    progress: Arc<AtomicU64>,
    /// Issue #25's automated response, empty until (if ever) `enable_response` sets it.
    /// Shared with the YARA worker, which quarantines through it.
    response: Arc<ResponseCell>,
    /// Issue #131: cross-engine verdict fusion, keyed the same way the correlator
    /// keys its own belief state (`(ppid, comm)` — see `verdict::EntityKey`). Every
    /// rule/Sigma/correlator finding folds in here alongside reaching the alert
    /// log, giving each entity a bounded, composed evidence trail — but the kill
    /// gate (`correlate`'s `maybe_kill`) deliberately does *not* read this fused,
    /// sticky state: it stays scoped to the triggering event's own evidence (PR
    /// #502 review — the entity's composed severity is a max over everything
    /// ever seen for `(ppid, comm)`, too coarse and too sticky to gate a
    /// destructive action on). YARA matches are folded in too (#614): the scan
    /// request carries the writing process's `(ppid, comm)` through the queue's
    /// settle delay ([`::yara::ScanContext`]), and the match is keyed to the same
    /// entity as the rule alerts on it.
    verdict: Arc<Mutex<verdict::VerdictEngine>>,
    /// Resolved once at construction ([`resolve_content_root`]) and reused
    /// by every `reload_content` call — the exe/cwd resolution reflects
    /// where the process actually started, which does not change at
    /// runtime, so re-resolving on every reload would add nothing but a
    /// syscall.
    content_root: PathBuf,
    /// Directory holding versioned ML model registries (`<state_dir>/ml/registry`),
    /// reused by `reload_content` to hot-reload the ML correlation scorer.
    model_root: PathBuf,
    /// Which canary touches become findings (#81).
    canary: canary::CanaryGate,
    /// The ransomware reflex's trigger (#82): a process that raised the burst rule and
    /// touched a canary inside one window. See [`rules::RansomwareJoin`].
    ransomware_join: Mutex<rules::RansomwareJoin>,
}

/// The verdict entity an event belongs to: `(ppid, comm)` plus the incarnation of the
/// parent when the sensor stamped one, so a recycled parent pid does not join the
/// previous parent's entity (#592).
fn entity_key(meta: &schema::EventMeta) -> verdict::EntityKey {
    verdict::EntityKey::new(meta.ppid, meta.comm.clone())
        .with_parent_generation(meta.parent_process_generation)
}

/// The ATT&CK technique the memfd-exec rule reports (`rules`, T1620 reflective code
/// loading): the trigger for a memory scan of that process (#85).
const MEMFD_EXEC_TECHNIQUE: &str = "T1620";

/// The ATT&CK technique the ransomware rules report (T1486): its detection carries a
/// damage manifest of the process's recent renames and deletions (#82).
const RANSOMWARE_TECHNIQUE: &str = "T1486";

/// The events the server keeps per detection (`MAX_EVENTS`, server/lib/detection-payload.ts,
/// #1060); a server unit test reads this line, in this file, and fails when the two differ.
const SERVER_MAX_EVENTS: usize = 128;
// The trigger plus the manifest: `1 + DAMAGE_MANIFEST_MAX <= SERVER_MAX_EVENTS`.
const _: () = assert!(DAMAGE_MANIFEST_MAX < SERVER_MAX_EVENTS);

/// The escalation decision (#612) as a free function so the YARA scan worker, which
/// has no `DetectionSink`, raises the same alert as every other engine (#614). A new
/// verdict snapshot (first sighting, a severity raise, or a recurrence outside the
/// dedup window — never a silently absorbed duplicate) whose composed severity
/// warrants it raises one `RESPONSE-ESCALATE` audit alert. Never kills or
/// quarantines, and works with or without `enable_response`.
fn escalate_if_warranted(alert_log: &AlertLog, fused: &verdict::Verdict) {
    if !::response::should_escalate(fused.severity) {
        return;
    }
    let message = format!(
        "escalated {}:{} at {:?} severity across {} source(s): {}",
        fused.entity.ppid,
        fused.entity.comm,
        fused.severity,
        fused.sources.len(),
        fused.techniques.join(", ")
    );
    alert_log.record("RESPONSE-ESCALATE", message);
}

/// What the enrichment learnt about an exec's image. `chain_verified`: the
/// verdict is Authenticode, whose `Valid` is a chain to a trusted root; macOS
/// `codesign` and the ES flags call ad-hoc signatures valid too.
fn image_signature(event: &Event) -> rules::ImageSignature {
    rules::ImageSignature {
        verdict: match event {
            Event::Exec(e) => e.signature,
            _ => None,
        },
        chain_verified: crate::host::SIGNATURE_CHAIN_VERIFIED,
    }
}

/// How long a technique already recorded for an entity stays "the same finding":
/// a second engine (or the same engine again) reporting it inside this window
/// folds in silently instead of producing a second alert. Matches the
/// ransomware-detection window's order of magnitude (`crates/rules/src/
/// exclusions.rs`'s `RANSOMWARE_RENAME_WINDOW_NS`) — long enough to absorb
/// ordinary cross-engine timing skew (Sigma/rules run inline, the correlator
/// reacts to the same event a few lines later), short enough that a genuine
/// second occurrence of the same technique still gets its own finding.
const VERDICT_DEDUP_WINDOW_NS: u64 = 30_000_000_000; // 30s

/// ATT&CK technique ids folded into a [`schema::detection::Detection`] from the
/// `technique` string this crate already uses as the dedup/alert-log key.
/// Same convention `tools/attack-coverage.py` uses to build the coverage doc:
/// a single alert can carry more than one id joined with `/` (a beacon flagged
/// both C2 and exfiltration, say) — split back out here. `BAYES` (the
/// correlator's belief-crossing sentinel) and Sigma's untagged `"Sigma"`
/// fallback (`detect_exec`, when a hit carries no `attack.tXXXX` tag) are not
/// real ATT&CK ids and fold to an empty list, same as
/// `tools/attack-coverage.py`'s own `BAYES_SENTINEL` skip.
fn techniques_from(technique: &str) -> Vec<String> {
    if technique == "BAYES"
        || technique == "Sigma"
        || technique == intel::matcher::IOC_TECHNIQUE
        || technique == recording::ML_BEHAVIOR_TECHNIQUE
    {
        Vec::new()
    } else {
        technique.split('/').map(str::to_string).collect()
    }
}

impl DetectionSink {
    /// `rule_state` arrives already seeded by the caller (from /proc or the platform's
    /// process list — see `commands`); `storage` is what the sink writes to and reads from.
    ///
    /// # Errors
    ///
    /// When the alert log or the raw event log cannot be opened, or the enrichment worker
    /// cannot be spawned.
    pub fn new(rule_state: rules::RuleState, storage: SinkStorage) -> std::io::Result<Self> {
        let alert_log = Arc::new(AlertLog::open(
            &storage.alerts_path,
            RECENT_ALERTS_CAPACITY,
        )?);
        let content_root = resolve_content_root(&storage.content_dir);
        let events_log = open_events_log(storage.events_path.as_deref())?;
        let verdict = Arc::new(Mutex::new(verdict::VerdictEngine::new(
            VERDICT_DEDUP_WINDOW_NS,
        )));
        let correlator = Arc::new(Mutex::new(correlator::CorrelationEngine::new()));
        let common_set = Arc::new(Mutex::new(
            load_common_set(&content_root).into_option().map(Arc::new),
        ));
        let rarity_stats = Arc::new(RarityStats::default());
        let ioc = Arc::new(intel::matcher::IocMatcher::new(&content_root));
        let enrich_queue = EnrichmentWorker {
            verdict: Arc::clone(&verdict),
            alert_log: Arc::clone(&alert_log),
            detection_spool: storage.detection_spool.clone(),
            ioc: Arc::clone(&ioc),
            correlator: Arc::clone(&correlator),
            common_set: Arc::clone(&common_set),
            rarity_stats: Arc::clone(&rarity_stats),
            events_log,
            event_spool: storage.event_spool,
        }
        .start()?;
        let model_root = storage.model_root;
        let ml_scorer = correlation::load_correlation_scorer(&model_root);
        let response = Arc::new(ResponseCell::new());
        Ok(Self {
            rule_state: Mutex::new(rule_state),
            correlator,
            ml_scorer: Mutex::new(ml_scorer),
            ml_throttle: Mutex::new(ml_throttle::MlThrottle::new()),
            ml_alerted: Mutex::new(store::BoundedMap::new(4096)),
            ml_score_samples: Mutex::new(store::BoundedMap::new(500)),
            sigma: Mutex::new(load_sigma_rules(&content_root).into_option()),
            common_set,
            ioc,
            own_traffic: Arc::new(crate::own_traffic::OwnTraffic::new()),
            rarity_stats,
            tamper_events: AtomicU64::new(0),
            yara: Mutex::new(
                start_yara(
                    &content_root,
                    alert_log.clone(),
                    response.clone(),
                    verdict.clone(),
                )
                .into_option(),
            ),
            memscan: Mutex::new(None),
            memory_source: std::sync::OnceLock::new(),
            alert_log,
            enrich_queue,
            detection_spool: storage.detection_spool,
            progress: Arc::new(AtomicU64::new(0)),
            response,
            verdict,
            content_root,
            model_root,
            canary: canary::CanaryGate::new(),
            ransomware_join: Mutex::new(rules::RansomwareJoin::new()),
        })
    }

    /// Returns a reference to the enrichment queue for health telemetry.
    pub fn enrich_queue(&self) -> &EnrichQueue {
        &self.enrich_queue
    }

    /// The fused verdict of the entity `meta` belongs to, or `None` while no finding was
    /// recorded for it. `agent replay` reads it to write one case per entity.
    pub fn verdict_for(&self, meta: &schema::EventMeta) -> Option<verdict::Verdict> {
        self.verdict.lock_recovering().peek(&entity_key(meta))
    }

    /// Stops the YARA file and memory scanners. A replay must not scan anything: the pids
    /// and paths in a recorded trace name processes and files of the host that captured
    /// it, not of the one replaying it.
    pub fn stop_host_scans(&self) {
        let yara = self.yara.lock_recovering().take();
        let memscan = self.memscan.lock_recovering().take();
        // Dropped after the locks are released, like `reload_content` does.
        drop((yara, memscan));
    }

    /// Hands out the shared progress counter for `tamper::progress::start` to
    /// sample (#102) — a clone of the `Arc`, not the sink itself, so the
    /// heartbeat writer thread needs no reference to the sink or its other
    /// state.
    pub fn progress_handle(&self) -> Arc<AtomicU64> {
        Arc::clone(&self.progress)
    }

    /// Installs the planted canaries (#81). Called once, before the sensor starts; a second
    /// call is ignored.
    pub fn set_tripwires(&self, tripwires: deception::Tripwires) {
        self.canary.set_tripwires(tripwires);
    }

    /// Tells the correlator which of the processes already running when the agent started are
    /// service mains (#52), as `(pid, ppid, image, generation)` read from the platform's process
    /// list, and returns how many qualified. The correlator learns service mains from the execs
    /// it sees, which a daemon started at boot never shows. Call once, before the sensor starts.
    pub fn seed_service_mains(
        &self,
        processes: impl IntoIterator<Item = (u32, Option<u32>, Option<String>, Option<u64>)>,
    ) -> usize {
        let mut engine = self.correlator.lock_recovering();
        processes
            .into_iter()
            .filter(|(pid, ppid, image, generation)| {
                engine.seed_service_main(*pid, *ppid, image.as_deref(), *generation)
            })
            .count()
    }

    /// Tells the rules the host's UTC offset in minutes (<https://github.com/synthaea-lab/agent/issues/17>); false when it is not a real one.
    pub fn set_local_utc_offset_minutes(&self, minutes: i32) -> bool {
        self.rule_state
            .lock_recovering()
            .set_local_utc_offset_minutes(minutes)
    }

    /// Declares the ordinary local hours (<https://github.com/synthaea-lab/agent/issues/64>); false when they are not a window.
    pub fn set_work_hours(&self, start: u32, end: u32) -> bool {
        self.rule_state.lock_recovering().set_work_hours(start, end)
    }

    /// Declares the accounts whose odd-hour logons are expected (<https://github.com/synthaea-lab/agent/issues/64>).
    pub fn set_odd_hour_exempt_accounts(&self, accounts: &[String]) -> usize {
        self.rule_state
            .lock_recovering()
            .set_odd_hour_exempt_accounts(accounts)
    }

    /// Gives the rules the platform's time zone (<https://github.com/synthaea-lab/agent/issues/15>); false when it has no answer for `now_secs`.
    pub fn set_local_zone(&self, zone: rules::LocalOffsetAt, now_secs: i64) -> bool {
        self.rule_state
            .lock_recovering()
            .set_local_zone(zone, now_secs)
    }

    /// Runs one auth event through the rules and returns their alerts, without writing them to
    /// the alert log. The rules still remember the logon (first-seen account, odd-hour quiet
    /// period), so a test that reads several logons gives each its own sink.
    #[cfg(any(test, feature = "test-fixtures"))]
    #[must_use]
    pub fn auth_alerts_for_test(&self, event: &schema::AuthEvent) -> Vec<rules::Alert> {
        self.rule_state.lock_recovering().on_auth(event)
    }

    /// Installs the executables allowed to touch a canary (#81). Called once, with the
    /// tripwires.
    pub fn set_canary_allow(&self, allow: deception::CanaryAllow) {
        self.canary.set_allow(allow);
    }

    /// Records a canary touch the gate did not excuse, and runs the ransomware join on it: the
    /// reflex kills when the same process also burst, unless the touch was judged late.
    fn record_canary_touch(&self, touch: canary::CanaryTouch<'_>) {
        let meta = touch.event.meta();
        let corroborated = self.ransomware_join.lock_recovering().note_canary(
            touch.pid,
            meta.process_generation,
            meta.timestamp_ns,
        );
        let raised = match &touch.outcome {
            canary::TouchOutcome::Raise { message } => {
                let entity = entity_key(meta);
                self.record(Finding::canary(&entity, message), &touch.event, Vec::new());
                true
            }
            // The finding was raised by the touch that started the cooldown; the reflex
            // does not wait for a new one.
            canary::TouchOutcome::Absorbed => false,
        };
        if corroborated && !touch.late {
            self.ransomware_reflex(touch.pid);
        } else if corroborated && raised {
            tracing::info!(
                pid = touch.pid,
                "deception: ransomware reflex skipped for a canary touch judged after the hold"
            );
        }
    }

    /// An IOC match found on the capture thread (a connect's destination, #60).
    fn record_ioc(&self, event: &Event, hit: intel::matcher::IocHit) {
        let message = hit.message(&event.meta().comm);
        let entity = entity_key(event.meta());
        self.record(Finding::ioc(&entity, &message, hit), event, Vec::new());
    }

    /// [`Self::record`] for a batch of plain `rules::Alert`s (no Sigma/
    /// correlator-specific `DetectionSource` needed) — the common case for every
    /// `rule_state`/`rules::evaluate_*` call site.
    fn record_rule_alerts(&self, event: &Event, alerts: impl IntoIterator<Item = rules::Alert>) {
        let entity = entity_key(event.meta());
        for alert in alerts {
            if alert.technique == MEMFD_EXEC_TECHNIQUE {
                self.request_memory_scan(event);
            }
            let is_burst = alert.technique == RANSOMWARE_TECHNIQUE;
            let corroborated = is_burst && self.note_ransomware_burst(event);
            let manifest = if is_burst {
                self.damage_manifest(event)
            } else {
                Vec::new()
            };
            self.record(Finding::rule(&entity, &alert), event, manifest);
            if corroborated {
                self.ransomware_reflex(event.meta().pid);
            }
        }
    }

    /// Runs one stateful rule step under the rule-state lock, **releases the lock**, then
    /// records what it returned. Recording can take the lock again (the ransomware damage
    /// manifest reads `touched_files`), and `std::sync::Mutex` is not reentrant, so a guard
    /// kept across that call would deadlock. Writing `record_rule_alerts(e, lock().on_x())`
    /// by hand keeps the guard until the end of the statement; go through this instead.
    fn rule_alerts(
        &self,
        event: &Event,
        step: impl FnOnce(&mut rules::RuleState) -> Vec<rules::Alert>,
    ) {
        let alerts = step(&mut self.rule_state.lock_recovering());
        self.record_rule_alerts(event, alerts);
    }

    /// Exec events: stateless rules, stateful rules, then Sigma.
    fn detect_exec(&self, wrapped: &Event, event: &schema::ExecEvent) {
        self.own_traffic.record_exec(event);
        self.canary.on_exec(event);
        self.record_rule_alerts(wrapped, rules::evaluate_exec(event));
        self.rule_alerts(wrapped, |state| state.on_exec(event));
        // This exec moved the stream clock: identity requests waiting for it may be due (#1041).
        let due = self.rule_state.lock_recovering().take_due_identity_alerts();
        self.record_due_identity_alerts(due);
        self.record_due_unit_stops();
        let sigma_guard = self.sigma.lock_recovering();
        if let Some(sigma) = sigma_guard.as_ref() {
            let entity = entity_key(&event.meta);
            for hit in sigma.eval_exec(event) {
                // The ATT&CK ids, not the raw `tags`: those keep the `attack.` prefix and the
                // tactic tags (`attack.execution`), which the server's grouping folds to one
                // base id, `attack`, so every Sigma detection related to every other.
                let technique = if hit.techniques.is_empty() {
                    "Sigma".to_string()
                } else {
                    hit.techniques.join("/")
                };
                let source = schema::detection::DetectionSource::Sigma {
                    rule_id: hit.title.clone(),
                };
                let finding = Finding {
                    entity: &entity,
                    technique: &technique,
                    message: &hit.title,
                    source,
                    severity: hit.severity,
                    score: None,
                    attributions: Vec::new(),
                };
                self.record(finding, wrapped, Vec::new());
            }
        }
    }

    /// `FileOpen` events: stateless rules, downloader-write history, and the
    /// budgeted YARA queue on write intent (off the event path).
    fn detect_file_open(&self, wrapped: &Event, event: &schema::FileOpenEvent) {
        let state_alerts = self.rule_state.lock_recovering().on_file_open(event);
        self.record_rule_alerts(
            wrapped,
            rules::evaluate_file_open(event)
                .into_iter()
                .chain(state_alerts),
        );
        // This event moved the stream clock: a queued unit stop may be due (#1085).
        self.record_due_unit_stops();
        if rules::has_write_intent(event.flags)
            && let Some((yara, _)) = self.yara.lock_recovering().as_ref()
        {
            let meta = wrapped.meta();
            let requester = match meta.user {
                schema::User::Unix { uid, gid } => Some(::yara::Requester { uid, gid }),
                // No uid to check on this platform: scanned as before.
                _ if !crate::host::USERS_HAVE_UID => None,
                // On unix a user the sensor could not resolve must not fall through to
                // the unrestricted read, which runs with `CAP_DAC_READ_SEARCH` (#594).
                _ => {
                    tracing::warn!(
                        pid = meta.pid,
                        path = %event.path,
                        "yara: not scanning a path opened by a user the sensor could not resolve"
                    );
                    return;
                }
            };
            yara.enqueue_for(
                std::path::PathBuf::from(&event.path),
                ::yara::ScanContext {
                    ppid: meta.ppid,
                    comm: meta.comm.clone(),
                    parent_generation: meta.parent_process_generation,
                    timestamp_ns: meta.timestamp_ns,
                    // The path is whatever the process named, even when the kernel
                    // refused the open: scan it only if that user could read it (#594).
                    requester,
                },
            );
        }
    }

    /// `FileQuarantine` events (macOS quarantine xattr, Windows
    /// `Zone.Identifier`): recorded for the T1204.002 download→exec join, no
    /// alert on their own (#365).
    fn detect_file_quarantine(&self, event: &schema::FileQuarantineEvent) {
        self.rule_state.lock_recovering().on_file_quarantine(event);
    }

    /// `BitsJob` events (Windows BITS-Client): recorded for the T1197
    /// download→exec join, no alert on their own (#284).
    fn detect_bits_job(&self, event: &schema::BitsJobEvent) {
        self.rule_state.lock_recovering().on_bits_job(event);
    }

    /// Connect events: stateless rules (unusual outbound from a web/DB
    /// service, issue #478), then beacon detection.
    fn detect_connect(&self, wrapped: &Event, event: &schema::ConnectEvent) {
        if let Some(hit) = self
            .ioc
            .check_connect(event.daddr, event.meta.timestamp_ns, || {
                self.own_connect(&event.meta, event.daddr)
            })
        {
            self.record_ioc(wrapped, hit);
        }
        self.record_rule_alerts(wrapped, rules::evaluate_connect(event));
        self.rule_alerts(wrapped, |state| state.on_connect(event));
    }

    /// `DnsQuery` events: the egress-domain join (it never alerts) and, on a listed domain or
    /// one of its subdomains, an IOC finding (#60).
    fn detect_dns_query(&self, wrapped: &Event, event: &schema::DnsQueryEvent) {
        if let Some(hit) = self
            .ioc
            .check_dns_query(&event.query, event.meta.timestamp_ns, || {
                self.own_dns_query(&event.meta, &event.query)
            })
        {
            self.record_ioc(wrapped, hit);
        }
        self.rule_state.lock_recovering().on_dns_query(event);
    }

    /// `NetworkFlow` events (conntrack polling, issue #92): same beacon detection as
    /// `detect_connect`, deduped per-flow so a poll-based source doesn't
    /// false-positive on one ordinary long-lived connection. The peer address is also checked
    /// against the IOC set (#60); every poll of one live flow repeats it, which the per-indicator
    /// cooldown absorbs.
    fn detect_network_flow(&self, wrapped: &Event, event: &schema::NetworkFlowEvent) {
        if let Some(hit) = self
            .ioc
            .check_connect(event.daddr, event.meta.timestamp_ns, || {
                self.own_connect(&event.meta, event.daddr)
            })
        {
            self.record_ioc(wrapped, hit);
        }
        self.rule_alerts(wrapped, |state| state.on_network_flow(event));
    }

    /// `ListenPort` events (`sock_diag` polling, issue #92): LISTENER-DRIFT.
    fn detect_listen_port(&self, wrapped: &Event, event: &schema::ListenPortEvent) {
        self.rule_alerts(wrapped, |state| state.on_listen_port(event));
    }

    /// `SocketListen` events: LISTENER-DRIFT at the `listen(2)` call, for the listener
    /// that is gone before the next poll.
    fn detect_socket_listen(&self, wrapped: &Event, event: &schema::SocketListenEvent) {
        self.rule_alerts(wrapped, |state| state.on_socket_listen(event));
    }

    /// `PolicyDenial` events (`SELinux` AVC #297, AppLocker/WDAC #283):
    /// POLICY-DENIAL-DRIFT (issue #774).
    fn detect_policy_denial(&self, wrapped: &Event, event: &schema::PolicyDenialEvent) {
        self.rule_alerts(wrapped, |state| state.on_policy_denial(event));
    }

    /// `Auth` events: brute-force/spray burst detection (T1110, pack #377).
    fn detect_auth(&self, wrapped: &Event, event: &schema::AuthEvent) {
        self.rule_alerts(wrapped, |state| state.on_auth(event));
    }

    /// `Session` events: a disconnected session reconnected from another client
    /// (T1563.002, #285).
    fn detect_session(&self, wrapped: &Event, event: &schema::SessionEvent) {
        self.rule_alerts(wrapped, |state| state.on_session(event));
    }

    /// `FileDelete` events: log-tamper detection (T1070.001/.002, pack #379), then the
    /// unlink half of the write-new-then-unlink T1486 shape (#512 part B), which needs
    /// the creation history `on_file_open` keeps.
    fn detect_file_delete(&self, wrapped: &Event, event: &schema::FileDeleteEvent) {
        self.record_rule_alerts(wrapped, rules::evaluate_file_delete(event));
        self.rule_alerts(wrapped, |state| state.on_file_delete(event));
    }

    /// `Signal` events: security-process tampering (T1562.001, issue #362).
    fn detect_signal(&self, wrapped: &Event, event: &schema::SignalEvent) {
        self.record_rule_alerts(wrapped, rules::evaluate_signal(event));
    }

    /// `IdentityChange` events (Linux, #266): SETUID-ROOT-REQUEST (T1548.001, #1041). A request
    /// is judged once its process's exec has had time to arrive, so the alerts returned here are
    /// those of earlier events, each attributed to its own.
    fn detect_identity_change(&self, event: &schema::IdentityChangeEvent) {
        let due = self.rule_state.lock_recovering().on_identity_change(event);
        self.record_due_identity_alerts(due);
    }

    /// Records the identity-request alerts that came due, each against the event it is about.
    fn record_due_identity_alerts(&self, due: Vec<(schema::IdentityChangeEvent, rules::Alert)>) {
        for (event, alert) in due {
            self.record_rule_alerts(&Event::IdentityChange(event), [alert]);
        }
    }

    /// Linux time requests (T1070.006) that waited for their writer's exec, each attributed to
    /// its own event.
    fn record_due_set_times(&self, now_ns: u64) {
        let due = self.rule_state.lock_recovering().take_due_set_times(now_ns);
        for (event, alert) in due {
            self.record_rule_alerts(&Event::FileSetTime(event), [alert]);
        }
    }

    /// Shadow-file reads (T1003.008) that waited for their reader's exec, each attributed to its
    /// own event.
    fn record_due_shadow_reads(&self, now_ns: u64) {
        let due = self
            .rule_state
            .lock_recovering()
            .take_due_shadow_reads(now_ns);
        for (event, alert) in due {
            self.record_rule_alerts(&Event::FileOpen(event), [alert]);
        }
    }

    /// Control drop-ins the manager wrote for a listed unit with no `systemctl set-property`
    /// behind them (SET-PROPERTY-DROPIN, agent#533), each attributed to its own rename.
    fn record_due_control_dropins(&self, now_ns: u64) {
        let due = self
            .rule_state
            .lock_recovering()
            .take_due_control_dropins(now_ns);
        for (event, alert) in due {
            self.record_rule_alerts(&Event::FileRename(event), [alert]);
        }
    }

    /// Security-unit stops whose wait is over (UNEXPLAINED-UNIT-STOP, #1085), each attributed to
    /// its own journal event.
    fn record_due_unit_stops(&self) {
        let due = self.rule_state.lock_recovering().take_due_unit_stops();
        for (event, alert) in due {
            self.record_rule_alerts(&Event::UnitStop(event), [alert]);
        }
    }

    /// `FileRename` events: a file renamed into a persistence path (deduplicated in
    /// `RuleState::on_file_rename`), mass-rename ransomware detection (T1486, issue #262) +
    /// write-volume corroboration (issue #82).
    fn detect_file_rename(&self, wrapped: &Event, event: &schema::FileRenameEvent) {
        self.rule_alerts(wrapped, |state| state.on_file_rename(event));
    }

    /// `FileLink` events (Linux, schema v76): a link to a credential file, a staging link to a
    /// persistence file, and a persistence path or system binary that links to a file a user
    /// wrote (package-install lineage excepted), see `RuleState::on_file_link`.
    fn detect_file_link(&self, wrapped: &Event, event: &schema::FileLinkEvent) {
        self.rule_alerts(wrapped, |state| state.on_file_link(event));
    }

    /// `FileWrite` events: no alert on their own — tracks per-pid write volume for
    /// the ransomware write-volume corroboration signal (T1486, issue #82),
    /// consumed on the next `FileRename`.
    fn detect_file_write(&self, event: &schema::FileWriteEvent) {
        self.rule_state.lock_recovering().on_file_write(event);
    }

    /// `MemfdCreate` events (Linux, issue #265): usually no alert on its own —
    /// tracks per-pid memfd-creation history consumed by the memfd-exec
    /// signal (T1620, issue #497) on a later `Exec`. Can still emit directly
    /// when a matching `/proc/.../fd/<n>` exec was already seen and is
    /// waiting on this corroborating evidence (#503 review: the two ring
    /// buffers can deliver out of order even though the kernel always
    /// creates the memfd before executing it).
    fn detect_memfd_create(&self, event: &schema::MemfdCreateEvent) {
        for alert in self.rule_state.lock_recovering().on_memfd_create(event) {
            self.emit(alert.technique, &alert.message);
        }
    }

    /// `AmsiContent` events (Windows, #282): the de-obfuscated buffer a
    /// runtime hands to AMSI — download cradles, AMSI tampering, reflective
    /// loads, credential-dumping modules, script hosts launching interpreters.
    fn detect_amsi_content(&self, wrapped: &Event, event: &schema::AmsiContentEvent) {
        self.record_rule_alerts(wrapped, rules::evaluate_amsi_content(event));
    }

    /// `LdapSearch` events (Windows, #364): roasting / privilege / trust /
    /// stored-password searches, then the enumeration-sweep burst.
    fn detect_ldap_search(&self, wrapped: &Event, event: &schema::LdapSearchEvent) {
        self.record_rule_alerts(wrapped, rules::evaluate_ldap_search(event));
        self.rule_alerts(wrapped, |state| state.on_ldap_search(event));
    }

    /// Writes one alert to the shared log and highlighted stderr. `pub(crate)`
    /// rather than private: `silence::spawn_monitor` (#71) emits a sensor-silence
    /// verdict through the exact same path as a rule/correlator/Sigma finding —
    /// one alert shape, whatever detected it.
    pub fn emit(&self, technique: &str, message: &str) {
        self.alert_log.record(technique, message.to_string());
    }

    /// [`Self::emit`] for an alert that says the agent itself is being impaired or no longer
    /// matches what was shipped (a silent sensor, a failed integrity or signature check), which
    /// the health beacon counts so the control plane can show a host where that happened (#863).
    pub fn emit_tamper(&self, technique: &str, message: &str) {
        self.tamper_events.fetch_add(1, Ordering::Relaxed);
        self.emit(technique, message);
    }

    /// Tamper-class alerts raised since the agent started, for the health beacon.
    pub fn tamper_events(&self) -> u64 {
        self.tamper_events.load(Ordering::Relaxed)
    }

    /// What the correlator's bounded web-shell pairing state and its UDP flow gate have shed since
    /// start, for the health beacon (#354). The engine lock is held for two field copies.
    pub fn correlator_shedding(
        &self,
    ) -> (correlator::WebShellShedding, correlator::UdpSendShedding) {
        let engine = self.correlator.lock_recovering();
        (engine.web_shell_shedding(), engine.udp_send_shedding())
    }

    /// IOC engine figures for the health beacon: indicators in force, findings raised, matches
    /// the cooldown absorbed (#60).
    pub fn ioc_counts(&self) -> (u64, u64, u64) {
        let stats = self.ioc.stats();
        (
            self.ioc.indicator_count() as u64,
            stats.raised.load(Ordering::Relaxed),
            stats.cooled_down.load(Ordering::Relaxed),
        )
    }

    /// IOC matches skipped as the agent's own control-plane traffic: made by this process, and by
    /// a second process on the agent's executable (<https://github.com/synthaea-lab/agent/issues/47>).
    pub fn ioc_own_skips(&self) -> (u64, u64) {
        let stats = self.ioc.stats();
        (
            stats.own_skipped.load(Ordering::Relaxed),
            stats.sibling_skipped.load(Ordering::Relaxed),
        )
    }

    /// Names the control plane whose traffic, from the agent, an IOC match skips (<https://github.com/synthaea-lab/agent/issues/47>), and
    /// starts following the addresses its host resolves to. `false` when the URL names no host.
    pub fn set_control_plane(&self, url: &str) -> bool {
        let set = self.own_traffic.set_control_plane(url);
        if set {
            self.own_traffic.spawn_refresh();
        }
        set
    }

    /// Whether a connection to `address` is the agent's own control-plane traffic.
    fn own_connect(
        &self,
        meta: &schema::EventMeta,
        address: std::net::IpAddr,
    ) -> intel::matcher::OwnMatch {
        if !self.own_traffic.is_control_plane_address(address) {
            return None;
        }
        self.own_traffic
            .origin(meta)
            .map(|origin| (origin, meta.pid))
    }

    /// Whether a lookup of `name` is the agent's own control-plane traffic.
    fn own_dns_query(&self, meta: &schema::EventMeta, name: &str) -> intel::matcher::OwnMatch {
        if !self.own_traffic.is_control_plane_name(name) {
            return None;
        }
        self.own_traffic
            .origin(meta)
            .map(|origin| (origin, meta.pid))
    }

    /// Issue #613: an operator's request to silence `technique` on the entity
    /// `(ppid, comm)` in the fused verdict. Returns whether the mark is new.
    /// Audited as `VERDICT-SUPPRESS` in the alert log, which itself keeps every
    /// finding: this only changes what the fused view (and so escalation) sees.
    ///
    /// # Errors
    ///
    /// An empty `comm` or `technique` (it could never match a finding), or the
    /// suppression list being full ([`verdict::MAX_SUPPRESSIONS`]).
    pub fn suppress_verdict(
        &self,
        ppid: u32,
        comm: &str,
        technique: &str,
    ) -> Result<bool, SuppressError> {
        if comm.is_empty() || technique.is_empty() {
            return Err(SuppressError::EmptyField);
        }
        let outcome = self
            .verdict
            .lock_recovering()
            .suppress(verdict::EntityKey::new(ppid, comm), technique);
        match outcome {
            verdict::SuppressOutcome::Added => {
                self.emit(
                    "VERDICT-SUPPRESS",
                    &format!("suppressed {technique} on {ppid}:{comm} by operator request"),
                );
                Ok(true)
            }
            verdict::SuppressOutcome::AlreadySuppressed => Ok(false),
            verdict::SuppressOutcome::Full => Err(SuppressError::Full),
        }
    }

    /// Issue #613: lifts a suppression made with [`Self::suppress_verdict`].
    /// Returns whether one was removed; audited as `VERDICT-UNSUPPRESS`.
    pub fn unsuppress_verdict(&self, ppid: u32, comm: &str, technique: &str) -> bool {
        let removed = self
            .verdict
            .lock_recovering()
            .unsuppress(&verdict::EntityKey::new(ppid, comm), technique);
        if removed {
            self.emit(
                "VERDICT-UNSUPPRESS",
                &format!("lifted suppression of {technique} on {ppid}:{comm} by operator request"),
            );
        }
        removed
    }

    /// Every active verdict suppression as `(ppid, comm, technique)`, for the
    /// agent status (issue #613).
    pub fn suppressions(&self) -> Vec<(u32, String, String)> {
        self.verdict
            .lock_recovering()
            .suppressions()
            .into_iter()
            .map(|(entity, technique)| (entity.ppid, entity.comm, technique))
            .collect()
    }

    /// The snapshot in force, for tests that check what a reload swapped in.
    #[cfg(test)]
    fn common_set(&self) -> Option<Arc<ml::features::common_set::CommonSetSnapshot>> {
        self.common_set.lock_recovering().clone()
    }

    /// The rarity evidence counters, for the health beacon (#76).
    pub fn rarity_stats(&self) -> Arc<RarityStats> {
        Arc::clone(&self.rarity_stats)
    }

    /// Handle to the alert funnel, for the IPC handler's `recent_detections`
    /// endpoint (issue #388).
    pub fn alert_log(&self) -> Arc<AlertLog> {
        Arc::clone(&self.alert_log)
    }
}

/// Opens the raw event log, when one was asked for. The enrichment worker owns the writer:
/// the log is file I/O, which must never stall the capture thread (#126).
fn open_events_log(events_path: Option<&Path>) -> std::io::Result<Option<JsonlWriter>> {
    events_path.map(JsonlWriter::open).transpose()
}

impl EventSink for DetectionSink {
    fn on_event(&self, event: Event) {
        // Detection runs in memory on the capture thread — no engine needs the hash
        // or signature synchronously (issue #126).
        self.correlate(&event);
        for touch in self.canary.on_event(&event) {
            self.record_canary_touch(touch);
        }
        match &event {
            Event::Exec(e) => self.detect_exec(&event, e),
            Event::FileOpen(e) => self.detect_file_open(&event, e),
            Event::UnitStop(e) => {
                self.rule_state.lock_recovering().on_unit_stop(e);
                self.record_due_unit_stops();
            }
            Event::Connect(e) => self.detect_connect(&event, e),
            Event::NetworkFlow(e) => self.detect_network_flow(&event, e),
            Event::DnsQuery(e) => self.detect_dns_query(&event, e),
            Event::ListenPort(e) => self.detect_listen_port(&event, e),
            Event::SocketListen(e) => self.detect_socket_listen(&event, e),
            Event::Auth(e) => self.detect_auth(&event, e),
            Event::Session(e) => self.detect_session(&event, e),
            Event::IdentityChange(e) => self.detect_identity_change(e),
            Event::FileDelete(e) => self.detect_file_delete(&event, e),
            Event::Signal(e) => self.detect_signal(&event, e),
            Event::FileQuarantine(e) => self.detect_file_quarantine(e),
            Event::BitsJob(e) => self.detect_bits_job(e),
            Event::FileRename(e) => self.detect_file_rename(&event, e),
            Event::FileLink(e) => self.detect_file_link(&event, e),
            Event::FileSetTime(e) => {
                self.rule_alerts(&event, |state| state.on_file_set_time(e));
            }
            Event::RawVolumeOpen(e) => {
                self.record_rule_alerts(&event, rules::evaluate_raw_volume_open(e));
            }
            Event::KernelModule(e) => {
                self.record_rule_alerts(&event, rules::evaluate_kernel_module(e));
            }
            Event::BpfOperation(e) => {
                self.record_rule_alerts(&event, rules::evaluate_bpf_operation(e));
            }
            Event::FileWrite(e) => self.detect_file_write(e),
            Event::MemfdCreate(e) => self.detect_memfd_create(e),
            Event::AmsiContent(e) => self.detect_amsi_content(&event, e),
            Event::Defender(e) => {
                self.record_rule_alerts(&event, rules::evaluate_defender_event(e));
            }
            Event::LdapSearch(e) => self.detect_ldap_search(&event, e),
            Event::NtlmAuth(e) => self.record_rule_alerts(&event, rules::evaluate_ntlm_auth(e)),
            Event::LogCleared(e) => {
                self.record_rule_alerts(&event, rules::evaluate_log_cleared(e));
            }
            Event::KerberosDelegationFailure(e) => {
                self.record_rule_alerts(&event, rules::evaluate_kerberos_delegation_failure(e));
            }
            Event::PolicyDenial(e) => self.detect_policy_denial(&event, e),
            Event::PackageChange(e) => {
                self.record_rule_alerts(&event, rules::evaluate_package_change(e));
            }
            Event::ProcessAccess(e) => {
                self.rule_alerts(&event, |state| state.on_process_access(e));
            }
            Event::Ptrace(e) => {
                self.rule_alerts(&event, |state| state.on_ptrace(e));
            }
            Event::Rlimit(e) => self.record_rule_alerts(&event, rules::evaluate_rlimit(e)),
            Event::WmiBinding(e) => {
                self.record_rule_alerts(&event, rules::evaluate_wmi_binding(e));
            }
            Event::ProcessVmWrite(e) => {
                self.record_rule_alerts(&event, rules::evaluate_process_vm_write(e));
            }
            Event::RemoteThread(e) => {
                self.rule_alerts(&event, |state| state.on_remote_thread(e));
            }
            Event::RegistrySet(e) => {
                self.rule_alerts(&event, |state| state.on_registry_set(e));
            }
            // New telemetry categories reach the engines as they land; until a rule
            // consumes them, logging below is the whole treatment.
            _ => {}
        }
        // Every event moves the stream clock the waiting time requests and shadow-file reads
        // are judged by.
        self.record_due_set_times(event.meta().timestamp_ns);
        self.record_due_shadow_reads(event.meta().timestamp_ns);
        self.record_due_control_dropins(event.meta().timestamp_ns);
        // Enrichment + the high-volume raw-event write happen off this thread, and
        // with them the findings that wait for the image's signature (#441).
        let gated = match &event {
            Event::Exec(e) => self.rule_state.lock_recovering().on_exec_signature_gated(e),
            _ => None,
        };
        if let Some((event, gated)) = self.enrich_queue.enqueue(event, gated) {
            self.record_rule_alerts(&event, [gated.unverified()]);
        }
        // Last: only counts as "progress" once everything above has actually
        // completed for this event (#102) — a hang anywhere above (a poisoned
        // lock, a wedged Sigma/YARA call) stops the heartbeat from advancing.
        self.progress.fetch_add(1, Ordering::Relaxed);
    }
}

/// Why [`DetectionSink::suppress_verdict`] refused an operator's suppression. The text is
/// what the CLI prints back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SuppressError {
    /// An empty `comm` or `technique`: the mark could never match a finding.
    #[error("comm and technique must not be empty")]
    EmptyField,
    /// [`verdict::MAX_SUPPRESSIONS`] marks are already active.
    #[error(
        "suppression list is full ({} entries): lift one first",
        verdict::MAX_SUPPRESSIONS
    )]
    Full,
}

#[cfg(test)]
mod tests;
