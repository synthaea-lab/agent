//! Platform-independent composition of the `run` pipeline. The platform
//! modules (`linux`, `windows`, `macos`) own sensor selection and platform-only wiring
//! (silence monitors, response, pollers); everything both share — transport,
//! the detection sink, the banner, the progress heartbeat — is assembled here,
//! so a new pipeline stage lands once instead of per-platform.

use std::{
    path::Path,
    sync::{Arc, Mutex},
};

use health::{
    DroppedCounter, HealthCollector, HealthCollectorConfig, HostCountersSource, NoopSpoolStats,
    RarityStatsSource, SensorHealthSource, SpoolStatsSource,
};
use pipeline::{
    ipc_handler::{AgentHandler, SensorHealthSlot},
    silence::{SilenceHealthSource, SourceStatus},
    sink::{DetectionSink, SinkStorage},
};
use tamper::heartbeat::SilenceMonitor;
use workers::shutdown::{SHUTDOWN_BUDGET, ShutdownPlan};

use super::{RunOptions, localzone};

/// What `run` composes before handing control to the platform's sensors.
pub(crate) struct RunPipeline {
    pub(crate) sink: Arc<DetectionSink>,
    /// `Some` when `--server` was given: the upload thread is already running
    /// and the sink is spooling — see [`delivery::upload`].
    // Read back by `health_collector` (spool stats + heartbeat client), which
    // only the platforms with a silence monitor call.
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
    pub(crate) transport: Option<delivery::upload::TransportHandle>,
    /// Where the platform deposits its sensor-health source for `cli health`
    /// (issue #388). Left empty on a platform with no silence monitor wired:
    /// the IPC handler then reports no sensors rather than invented ones.
    #[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
    pub(crate) sensor_health: SensorHealthSlot,
}

/// Plants the configured canary files and hands the sink the tripwires over them (#81).
/// Called before the sensors start, so the first touch of a canary is already matched.
///
/// The decoy tokens in those canaries are registered, as hashes, with the control plane when
/// there is one (`transport`); standalone, or with the upload disabled, they are planted and
/// never recognised anywhere.
pub(crate) fn plant_canaries(
    sink: &DetectionSink,
    deception: &config::DeceptionConfig,
    storage: &config::StorageConfig,
    transport: Option<&delivery::upload::TransportHandle>,
) {
    let (tripwires, decoys) = crate::deception::start_with_decoys(deception, &storage.state_dir);
    if let Some(tripwires) = tripwires {
        sink.set_tripwires(tripwires);
        sink.set_canary_allow(crate::deception::canary_allow(deception));
        crate::deception::spawn_refresh(deception.clone(), storage.state_dir.clone());
    }
    match transport {
        Some(handle) => crate::deception::register_decoys_in_background(
            std::sync::Arc::clone(&handle.client),
            decoys,
        ),
        None if !decoys.is_empty() => tracing::info!(
            count = decoys.len(),
            "deception: no control plane, decoy credentials are planted but nothing will recognise them"
        ),
        None => {}
    }
}

/// Hands the rules the host's local time, which turns ODD-HOUR-LOGON on (<https://github.com/synthaea-lab/agent/issues/17>, <https://github.com/synthaea-lab/agent/issues/15>): the
/// platform's time zone when the host names one (daylight saving followed), and the operator's
/// `[detection] utc_offset_minutes` over it when set. An offset no timezone has is logged and
/// ignored rather than guessed; with neither the rule stays off.
pub(crate) fn apply_detection(sink: &DetectionSink, detection: &config::DetectionConfig) {
    apply_platform_zone(sink);
    apply_odd_hour_calibration(sink, detection);
    let Some(minutes) = detection.utc_offset_minutes else {
        return;
    };
    if sink.set_local_utc_offset_minutes(minutes) {
        tracing::info!(
            minutes,
            "detection: host local time set, odd-hour logon rule on"
        );
    } else {
        tracing::warn!(
            minutes,
            "detection: utc_offset_minutes is outside -720..=840, odd-hour logon rule stays off"
        );
    }
}

/// Indexes of the exempt entries that contain a backslash (`DOMAIN\name`): kept, not rejected,
/// but they match nothing today.
fn backslash_exempt_entries(entries: &[String]) -> Vec<usize> {
    entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.contains('\\'))
        .map(|(index, _)| index)
        .collect()
}

/// The operator's declared ordinary hours and exempt accounts for ODD-HOUR-LOGON (<https://github.com/synthaea-lab/agent/issues/64>);
/// nothing changes for a host that declared neither.
fn apply_odd_hour_calibration(sink: &DetectionSink, detection: &config::DetectionConfig) {
    if let Some([start, end]) = detection.work_hours {
        if sink.set_work_hours(start, end) {
            if start == 0 && end == 24 {
                tracing::info!(
                    start,
                    end,
                    "detection: odd-hour logon window declared; every hour is ordinary, so the rule will not alert"
                );
            } else {
                tracing::info!(start, end, "detection: odd-hour logon window declared");
            }
        } else {
            tracing::warn!(
                start,
                end,
                "detection: work_hours is not a window, the default 07:00-20:00 stays"
            );
        }
    }
    if !detection.odd_hour_exempt_accounts.is_empty() {
        for index in backslash_exempt_entries(&detection.odd_hour_exempt_accounts) {
            tracing::warn!(
                index,
                "detection: an exempt entry contains a backslash; no sensor reports DOMAIN\\name for a logon today, so it exempts nothing (write the bare name, or NAME|SID)"
            );
        }
        let kept = sink.set_odd_hour_exempt_accounts(&detection.odd_hour_exempt_accounts);
        tracing::info!(
            count = kept,
            "detection: accounts exempt from the odd-hour logon rule"
        );
        // A guard against drift only: `config::load` already refuses every entry the rules drop
        // (blank, over-long, a malformed SID part, past the limit), so this does not fire after a
        // normal load; both grammars are checked against one shared table of entries.
        if kept != detection.odd_hour_exempt_accounts.len() {
            tracing::warn!(
                declared = detection.odd_hour_exempt_accounts.len(),
                kept,
                "detection: some exempt entries were dropped (blank, over-long, malformed or past the limit)"
            );
        }
    }
}

/// Asks the platform for the host's time zone and gives it to the rules. Not given when the
/// host names no zone (a minimal Unix container is UTC to the C library by default, which is
/// not a choice anyone made) or the platform cannot convert the present.
fn apply_platform_zone(sink: &DetectionSink) {
    if !localzone::configured() {
        tracing::info!(
            "detection: the host names no time zone; odd-hour logon rule off unless utc_offset_minutes is set"
        );
        return;
    }
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or_default();
    if sink.set_local_zone(localzone::utc_offset_minutes_at, now_secs) {
        tracing::info!("detection: platform time zone in use, odd-hour logon rule on");
    } else {
        tracing::warn!(
            "detection: the platform gave no time zone offset; odd-hour logon rule off unless utc_offset_minutes is set"
        );
    }
}

/// What every platform's `cmd_run` does before its sensors, in this order: build the shared
/// pipeline ([`wire_run_pipeline`]), set `--alert-details` (#319), hand the rules the host's
/// time ([`apply_detection`]), and plant the canaries ([`plant_canaries`]).
///
/// `rule_state` is the platform's seeded process table (`seeded_rule_state`), the one thing
/// that differs between the platforms here.
pub(crate) fn start_pipeline(
    opts: &RunOptions<'_>,
    rule_state: rules::RuleState,
) -> anyhow::Result<RunPipeline> {
    let pipeline = wire_run_pipeline(opts, rule_state)?;
    // #319. Set before any sensor starts; the one alert `wire_run_pipeline` can raise
    // itself (UPLOAD-DISABLED) is the agent's own text, not an event's.
    pipeline
        .sink
        .alert_log()
        .set_stderr_details(opts.alert_details);
    apply_detection(&pipeline.sink, opts.detection);
    plant_canaries(
        &pipeline.sink,
        opts.deception,
        opts.storage,
        pipeline.transport.as_ref(),
    );
    Ok(pipeline)
}

/// Builds the shared pipeline: optional transport (spool + upload thread),
/// the detection sink (spooling into it when transport is on), the operator
/// banner, the progress-backed liveness heartbeat (#102), and the local IPC
/// control channel served to `cli` (#388).
fn wire_run_pipeline(
    opts: &RunOptions<'_>,
    rule_state: rules::RuleState,
) -> anyhow::Result<RunPipeline> {
    let RunOptions {
        alerts,
        events,
        server,
        ipc_endpoint,
        content_dir,
        storage,
        ..
    } = *opts;
    // Transport first: the sink needs the spool handle at construction.
    let spool_cap = delivery::upload::spool_cap_bytes(storage.spool_max_mb);
    let (transport, upload_disabled) = match server {
        None => (None, None),
        Some(control_plane) => {
            match delivery::upload::start_or_disable(&control_plane, alerts, spool_cap)? {
                delivery::upload::UploadStart::Running(handle) => (Some(handle), None),
                delivery::upload::UploadStart::Disabled(reason) => (None, Some(reason)),
            }
        }
    };
    let sink_storage = SinkStorage {
        events_path: events.map(Path::to_path_buf),
        event_spool: transport.as_ref().map(|t| Arc::clone(&t.spool)),
        detection_spool: transport.as_ref().map(|t| Arc::clone(&t.detection_spool)),
        ..SinkStorage::new(
            alerts,
            content_dir,
            pipeline::sink::model_root(&storage.state_dir),
        )
    };
    let sink = Arc::new(DetectionSink::new(rule_state, sink_storage)?);
    sink.start_correlator_ticker()?;
    // Reading another process's memory is `sensor-linux-procmem`'s mechanism; no other
    // OS has one yet.
    #[cfg(target_os = "linux")]
    sink.enable_memory_scanning(Arc::new(crate::memscan::ProcMemSource));
    // The agent's own control-plane traffic is not an IOC finding (https://github.com/synthaea-lab/agent/issues/47), and only that
    // destination is: the agent's binary pointed anywhere else still raises.
    if let Some(control_plane) = &server
        && !sink.set_control_plane(&control_plane.endpoint.url)
    {
        tracing::warn!(
            url = control_plane.endpoint.url.as_str(),
            "ioc: the control-plane URL names no host; the agent's own traffic to it will raise"
        );
    }

    // The fleet common-set snapshot and per-site ML threshold calibration:
    // off unless this build embeds a `snapshot` key.
    if let Some(handle) = &transport {
        pipeline::snapshot_fetch::spawn_if_enabled(
            Arc::clone(&handle.client),
            content_dir.to_path_buf(),
            Arc::clone(&sink),
        );
        // The tenant `cli enroll` recorded pins the site-threshold manifests to it; a host without
        // one (enrolled before the server returned it) is unpinned.
        let expected_tenant = match config::tenant::read_tenant_id(&storage.state_dir) {
            Ok(tenant) => tenant,
            Err(e) => {
                tracing::warn!(
                    error = %e,
                    path = %config::tenant::tenant_id_path(&storage.state_dir).display(),
                    "ml threshold sync: the recorded tenant is unreadable, manifests are not pinned to a tenant"
                );
                None
            }
        };
        pipeline::ml_threshold_sync::spawn_if_enabled(
            Arc::clone(&handle.client),
            content_dir.to_path_buf(),
            Arc::clone(&sink),
            expected_tenant.as_deref(),
        );
    }

    // Said where the operator reads it (the journal) and in the alert log, where `cli` and
    // the console look: detection runs, upload does not (`offline_fallback`).
    if let Some(reason) = &upload_disabled {
        eprintln!("Synthaea agent — UPLOAD DISABLED: {reason}");
        sink.emit("UPLOAD-DISABLED", reason);
    }
    eprintln!("Synthaea agent — detection active (Ctrl-C to stop)");
    eprintln!(
        "alerts: {} · events: {}",
        alerts.display(),
        events.map_or_else(|| "off".to_string(), |p| p.display().to_string())
    );
    if let (Some(control_plane), true) = (server, transport.is_some()) {
        let url = &control_plane.endpoint.url;
        eprintln!(
            "server: {url} · event spool: {} · detection spool: {} (store-and-forward, at-least-once)",
            alerts.with_file_name("spool").display(),
            alerts.with_file_name("detection-spool").display(),
        );
    }

    // Progress-backed liveness (#102): started here because it only needs a
    // clone of the shared counter, not the sink itself.
    tamper::progress::start(
        tamper::progress::heartbeat_path_for(alerts),
        sink.progress_handle(),
        tamper::progress::WRITE_INTERVAL,
    )?;

    // Local control channel (#388): non-fatal by design, see `ipc_handler`.
    let sensor_health: SensorHealthSlot = Arc::new(std::sync::OnceLock::new());
    pipeline::ipc_handler::spawn(
        ipc_endpoint.to_string(),
        AgentHandler::new(
            sink.alert_log(),
            Arc::clone(&sensor_health),
            Arc::clone(&sink),
        ),
    );

    Ok(RunPipeline {
        sink,
        transport,
        sensor_health,
    })
}

/// Builds the health-beacon collector (#134) over the platform's silence
/// monitor, and publishes the same live snapshot to `cli health` (#388) so the
/// two never disagree. The caller spawns it and owns its shutdown.
///
/// The beacon is logged every tick and, with `--server`, sent as a `POST` to the
/// heartbeat endpoint — the signal the control plane's silent-agent detection
/// keys on (contract in `docs/architecture/control-plane.md`). Windows agents
/// were invisible to it until they called this too (#317).
#[cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]
pub(crate) fn health_collector(
    pipeline: &RunPipeline,
    silence_monitor: Arc<Mutex<SilenceMonitor>>,
    best_effort_sources: Vec<SourceStatus>,
    host_counters: Arc<dyn HostCountersSource>,
) -> HealthCollector {
    let spool_stats: Arc<dyn SpoolStatsSource> = match &pipeline.transport {
        Some(t) => Arc::new(delivery::upload::SpoolHealth {
            events: Arc::clone(&t.spool),
            detections: Arc::clone(&t.detection_spool),
        }),
        None => Arc::new(NoopSpoolStats),
    };
    let heartbeat_client = pipeline.transport.as_ref().map(|t| Arc::clone(&t.client));
    let silence_health: Arc<dyn SensorHealthSource> = Arc::new(SilenceHealthSource::new(
        silence_monitor,
        best_effort_sources,
    ));
    let _ = pipeline.sensor_health.set(Arc::clone(&silence_health));
    HealthCollector::new(
        HealthCollectorConfig::default(),
        silence_health,
        spool_stats,
        Arc::new(pipeline.sink.enrich_queue().clone()) as Arc<dyn DroppedCounter>,
        pipeline.sink.rarity_stats() as Arc<dyn RarityStatsSource>,
        host_counters,
        move |beacon| {
            tracing::info!(
                sensors = beacon.sensors.len(),
                spool_bytes = beacon.spool_bytes,
                enrich_dropped = beacon.enrich_dropped,
                rarity_applied = beacon.rarity_applied,
                rarity_withheld = beacon.rarity_withheld,
                rarity_unapplied = beacon.rarity_unapplied,
                watchdog_restarts = beacon.watchdog_restarts,
                tamper_events = beacon.tamper_events,
                parent_image_evicted_live = beacon.parent_image_evicted_live,
                parent_image_evicted_dead = beacon.parent_image_evicted_dead,
                ioc_indicators = beacon.ioc_indicators,
                ioc_findings = beacon.ioc_findings,
                ioc_cooled_down = beacon.ioc_cooled_down,
                ioc_own_skipped = beacon.ioc_own_skipped,
                ioc_sibling_skipped = beacon.ioc_sibling_skipped,
                alerts_dropped = beacon.alerts_dropped,
                ring_dropped = beacon.ring_dropped,
                exec_ring_dropped = beacon.exec_ring_dropped,
                syscall_exit_dropped = beacon.syscall_exit_dropped,
                reorder_late = beacon.reorder_late,
                reorder_forced = beacon.reorder_forced,
                etw_pid_cache_evicted = beacon.etw_pid_cache_evicted,
                etw_silo_evicted = beacon.etw_silo_evicted,
                etw_marks_dropped = beacon.etw_marks_dropped,
                etw_quarantine_unremembered = beacon.etw_quarantine_unremembered,
                etw_registry_unresolved_writes = beacon.etw_registry_unresolved_writes,
                etw_registry_keys_evicted = beacon.etw_registry_keys_evicted,
                etw_registry_names_truncated = beacon.etw_registry_names_truncated,
                etw_cmdlines_from_creation = beacon.etw_cmdlines_from_creation,
                etw_cmdlines_lost = beacon.etw_cmdlines_lost,
                etw_creation_cmdlines_shed = beacon.etw_creation_cmdlines_shed,
                web_shell_pending_overflow = beacon.web_shell_pending_overflow,
                web_shell_requests_evicted = beacon.web_shell_requests_evicted,
                web_shell_late_window_expired = beacon.web_shell_late_window_expired,
                udp_send_repeats_suppressed = beacon.udp_send_repeats_suppressed,
                udp_send_flows_evicted = beacon.udp_send_flows_evicted,
                "health beacon"
            );
            // #24/#134: the dedicated health channel — best-effort, an
            // unreachable server is nominal (events spool; the beacon's next
            // tick retries by construction).
            if let Some(client) = &heartbeat_client
                && let Err(e) = client.send_heartbeat(&beacon)
            {
                tracing::debug!(error = %e, "health beacon heartbeat POST failed");
            }
        },
    )
}

/// How long [`finish_run`] waits for the enrichment queue to empty.
const ENRICH_FLUSH_BOUND: std::time::Duration = std::time::Duration::from_secs(1);

/// The end of `agent run`, once the primary sensor has returned (Ctrl-C or a sensor failure),
/// shared by all three platforms (#147).
///
/// 1. Flushes the enrichment queue, bounded by [`ENRICH_FLUSH_BOUND`], so findings the sink
///    already accepted reach the spool before the uploader's last drain. A stalled enrichment
///    only costs that bound, never the whole shutdown deadline.
/// 2. Winds `shutdown`'s workers down: all are signalled at once, then joined against one
///    [`SHUTDOWN_BUDGET`]. A worker still running at the deadline is logged and detached.
///
/// Whatever is still spooled afterwards is redelivered on the next start (at-least-once).
/// Returns the names of the workers that missed the deadline.
pub(crate) fn finish_run(sink: &DetectionSink, shutdown: ShutdownPlan) -> Vec<&'static str> {
    finish_run_within(
        || sink.enrich_queue().flush(ENRICH_FLUSH_BOUND),
        shutdown,
        SHUTDOWN_BUDGET,
    )
}

/// [`finish_run`] with the flush and the budget given, so a test can hold the enrichment
/// worker and does not wait the production 6 s. `flush` returns whether the queue emptied.
/// The order is the point: the flush runs first, so the uploaders' last drain sees what it put
/// in the spool.
fn finish_run_within(
    flush: impl FnOnce() -> bool,
    shutdown: ShutdownPlan,
    budget: std::time::Duration,
) -> Vec<&'static str> {
    if !flush() {
        tracing::warn!("pending detection/event queue did not flush before shutdown");
    }
    let stragglers = shutdown.execute(budget);
    if !stragglers.is_empty() {
        tracing::warn!(
            ?stragglers,
            "workers still running at the shutdown deadline"
        );
    }
    stragglers
}

#[cfg(test)]
mod tests {
    use super::backslash_exempt_entries;

    #[test]
    fn an_exempt_entry_with_a_backslash_is_flagged_not_dropped() {
        let entries: Vec<String> = [
            "svc_backup",
            "CORP\\oncall",
            "ok|S-1-5-21-1-2-3-1004",
            "A\\b|S-1-5-21-1-2-3-*",
        ]
        .map(String::from)
        .to_vec();
        assert_eq!(backslash_exempt_entries(&entries), vec![1, 3]);
        assert!(backslash_exempt_entries(&[]).is_empty());
    }

    use std::sync::OnceLock;

    use tamper::heartbeat::SensorHeartbeat;

    use super::*;

    #[test]
    fn the_health_beacon_and_cli_health_read_the_same_silence_monitor() {
        // #317: Windows builds its beacon here now, and used to publish the
        // `cli health` source itself — the helper must keep doing that, over
        // the very monitor the beacon reads.
        let dir = std::env::temp_dir().join(format!("common-health-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let pipeline = RunPipeline {
            sink: Arc::new(
                DetectionSink::new(
                    rules::RuleState::new(),
                    SinkStorage {
                        events_path: Some(dir.join("events.jsonl")),
                        ..SinkStorage::new(
                            dir.join("alerts.ndjson"),
                            dir.join("content"),
                            dir.join("ml-registry"),
                        )
                    },
                )
                .unwrap(),
            ),
            transport: None,
            sensor_health: Arc::new(OnceLock::new()),
        };
        let monitor = Arc::new(Mutex::new(SilenceMonitor::new()));

        let _collector = health_collector(
            &pipeline,
            Arc::clone(&monitor),
            Vec::new(),
            Arc::new(crate::host_counters::AgentHostCounters::new(
                Arc::clone(&pipeline.sink),
                crate::host_counters::WatchdogReport::default(),
            )),
        );
        monitor
            .lock()
            .unwrap()
            .register(SensorHeartbeat::new("windows-etw"), 1, 0);

        let published = pipeline.sensor_health.get().expect("cli health source");
        let names: Vec<String> = published
            .sensor_health()
            .into_iter()
            .map(|s| s.name)
            .collect();
        // The sink holds its files open, and Windows can't delete an open file.
        drop(pipeline);
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(names, ["windows-etw"]);
    }

    fn finish_run_sink(name: &str) -> (Arc<DetectionSink>, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("common-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let sink = Arc::new(
            DetectionSink::new(
                rules::RuleState::new(),
                SinkStorage {
                    events_path: Some(dir.join("events.jsonl")),
                    ..SinkStorage::new(
                        dir.join("alerts.ndjson"),
                        dir.join("content"),
                        dir.join("ml-registry"),
                    )
                },
            )
            .unwrap(),
        );
        (sink, dir)
    }

    /// #147: Windows and macOS ended `cmd_run` with no flush and no shutdown, so the upload
    /// loop never made its final drain. Every registered worker must be signalled and joined.
    #[test]
    fn finish_run_signals_and_joins_every_registered_worker() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let (sink, dir) = finish_run_sink("finish-joins");
        let stop = Arc::new(AtomicBool::new(false));
        let drained = Arc::new(AtomicBool::new(false));
        let (worker_stop, worker_drained) = (Arc::clone(&stop), Arc::clone(&drained));
        let handle = std::thread::spawn(move || {
            workers::shutdown::sleep_unless_stopped(
                &worker_stop,
                std::time::Duration::from_secs(60),
            );
            // The final drain an upload loop makes once it sees the stop.
            worker_drained.store(true, Ordering::SeqCst);
        });
        let mut plan = ShutdownPlan::default();
        let signal = Arc::clone(&stop);
        plan.register(
            "worker",
            move || signal.store(true, Ordering::SeqCst),
            handle,
        );

        let started = std::time::Instant::now();
        let stragglers = finish_run(&sink, plan);

        assert!(stragglers.is_empty(), "{stragglers:?}");
        assert!(
            drained.load(Ordering::SeqCst),
            "the worker did not finish its drain"
        );
        assert!(
            started.elapsed() < SHUTDOWN_BUDGET,
            "a cooperative worker must not use the whole budget"
        );
        drop(sink);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A worker that ignores its stop must not hold the exit hostage: it is named and
    /// detached once the budget is spent.
    #[test]
    fn finish_run_names_a_stuck_worker_and_returns_within_the_budget() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let release = Arc::new(AtomicBool::new(false));
        let held = Arc::clone(&release);
        let handle = std::thread::spawn(move || {
            while !held.load(Ordering::SeqCst) {
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
        });
        let mut plan = ShutdownPlan::default();
        plan.register("stuck", || {}, handle);

        let budget = std::time::Duration::from_millis(300);
        let started = std::time::Instant::now();
        let stragglers = finish_run_within(|| true, plan, budget);
        let took = started.elapsed();
        release.store(true, Ordering::SeqCst);

        assert_eq!(stragglers, ["stuck"]);
        assert!(took < budget * 3, "{took:?}");
    }

    /// #147: the queue must be empty when the uploaders are told to stop, or their last drain
    /// misses the findings still in it. The detection's callback is slow, so a flush that ran
    /// after the signal (or not at all) would see it undelivered.
    #[test]
    fn finish_run_empties_the_enrich_queue_before_it_signals_the_uploaders() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let delivered = Arc::new(AtomicUsize::new(0));
        let on_detection = Arc::clone(&delivered);
        let queue = pipeline::EnrichQueue::start_with_detections(
            enrich::Enricher::new(),
            |_, _| {},
            move |_| {
                std::thread::sleep(std::time::Duration::from_millis(300));
                on_detection.fetch_add(1, Ordering::SeqCst);
            },
        )
        .unwrap();
        queue
            .enqueue_detection(schema::detection::Detection {
                timestamp_ns: 1,
                severity: schema::detection::Severity::High,
                title: "queued before the stop".into(),
                source: schema::detection::DetectionSource::Rule {
                    rule_id: "T1059".into(),
                },
                score: None,
                attributions: Vec::new(),
                techniques: Vec::new(),
                events: Vec::new(),
            })
            .unwrap();

        let seen_at_stop = Arc::new(AtomicUsize::new(usize::MAX));
        let (observed, signalled) = (Arc::clone(&seen_at_stop), Arc::clone(&delivered));
        let mut plan = ShutdownPlan::default();
        plan.register(
            "uploader",
            move || observed.store(signalled.load(Ordering::SeqCst), Ordering::SeqCst),
            std::thread::spawn(|| {}),
        );

        let stragglers = finish_run_within(
            || queue.flush(ENRICH_FLUSH_BOUND),
            plan,
            std::time::Duration::from_secs(1),
        );

        assert!(stragglers.is_empty(), "{stragglers:?}");
        assert_eq!(
            seen_at_stop.load(Ordering::SeqCst),
            1,
            "the uploaders were told to stop before the queued finding was delivered"
        );
    }

    struct PreludeFixture {
        dir: tempfile::TempDir,
        storage: config::StorageConfig,
        deception: config::DeceptionConfig,
        detection: config::DetectionConfig,
        canary_dir: std::path::PathBuf,
        alerts: std::path::PathBuf,
        content_dir: std::path::PathBuf,
        ipc_endpoint: String,
    }

    impl PreludeFixture {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let canary_dir = dir.path().join("canaries");
            std::fs::create_dir_all(&canary_dir).unwrap();
            Self {
                storage: config::StorageConfig {
                    state_dir: dir.path().join("state"),
                    spool_max_mb: 1,
                },
                deception: config::DeceptionConfig {
                    canary_dirs: vec![canary_dir.clone()],
                    ..Default::default()
                },
                detection: config::DetectionConfig::default(),
                alerts: dir.path().join("alerts.ndjson"),
                content_dir: dir.path().join("content"),
                // A path under the temp dir. On Windows the endpoint is a named pipe name,
                // not a path, so it fails to bind there; that is non-fatal (the agent runs
                // without the IPC server), so the prelude test is the same on every OS.
                ipc_endpoint: dir.path().join("agent.sock").display().to_string(),
                canary_dir,
                dir,
            }
        }

        fn options<'a>(
            &'a self,
            server: Option<delivery::upload::ControlPlane<'a>>,
        ) -> RunOptions<'a> {
            RunOptions {
                alerts: &self.alerts,
                events: None,
                storage: &self.storage,
                alert_details: true,
                response: policy::ResponsePolicy::default(),
                response_provenance: delivery::response_policy::Provenance::NoPolicy,
                enable_tls_capture: false,
                enable_readline_capture: false,
                enable_dns_capture: false,
                server,
                ipc_endpoint: &self.ipc_endpoint,
                content_dir: &self.content_dir,
                log_sources: &[],
                deception: &self.deception,
                detection: &self.detection,
                config_path: self.dir.path(),
            }
        }
    }

    #[test]
    fn the_run_prelude_builds_the_sink_and_plants_the_canaries() {
        // `start_pipeline` reads the host's zone, which on Unix is `TZ`.
        #[cfg(unix)]
        let _tz = super::localzone::TzGuard::new();
        let fixture = PreludeFixture::new();
        let pipeline = start_pipeline(&fixture.options(None), rules::RuleState::new())
            .expect("the standalone prelude");

        assert!(pipeline.transport.is_none(), "no server, no transport");
        assert!(
            std::fs::read_dir(&fixture.canary_dir)
                .unwrap()
                .next()
                .is_some(),
            "a canary file was planted in the configured directory"
        );
        drop(pipeline);
    }

    /// The one alert the prelude raises itself: an upload that cannot start with
    /// `offline_fallback` on keeps detection running and says so. It is raised inside
    /// `wire_run_pipeline`, before `start_pipeline` sets `alert_details` (#319): the text is
    /// the agent's own, not an event's, so `--alert-details` does not change it.
    #[test]
    fn the_run_prelude_reports_an_upload_that_could_not_start_and_goes_on() {
        #[cfg(unix)]
        let _tz = super::localzone::TzGuard::new();
        let fixture = PreludeFixture::new();
        let missing_ca = fixture.dir.path().join("no-such-ca.pem");
        let endpoint = delivery::control_plane::ControlPlaneEndpoint {
            url: "https://127.0.0.1:1".to_string(),
            ca_cert: Some(missing_ca),
            client_cert: None,
        };
        let server = delivery::upload::ControlPlane {
            endpoint: &endpoint,
            offline_fallback: true,
        };
        let pipeline = start_pipeline(&fixture.options(Some(server)), rules::RuleState::new())
            .expect("offline fallback keeps running");

        assert!(pipeline.transport.is_none(), "the upload did not start");
        let recent = pipeline.sink.alert_log().latest(10);
        assert!(
            recent.iter().any(|a| a.technique == "UPLOAD-DISABLED"),
            "UPLOAD-DISABLED was not raised: {:?}",
            recent.iter().map(|a| &a.technique).collect::<Vec<_>>()
        );
        drop(pipeline);
    }

    /// #15: the agent's own wiring of the platform zone. `localzone` and the rules each have
    /// tests; this one runs `apply_detection` and reads what the rules then decide.
    #[cfg(unix)]
    mod zone_wiring {
        use super::*;

        /// Friday 2026-10-30 00:00 UTC: not a weekend in any zone the tests use, so the
        /// weekend exemption plays no part in what they read.
        const FRIDAY_2026_10_30_MIDNIGHT_UTC_NS: u64 = 1_793_318_400 * 1_000_000_000;
        const NANOS_PER_HOUR: u64 = 3_600_000_000_000;

        /// A fresh sink and rule state in a directory that is removed even if the test fails.
        /// Each assertion takes its own: the rules remember a logon, so an alert on one sink
        /// would silence a later, earlier-in-time logon on the same sink (8 h quiet period).
        fn fresh_sink() -> (Arc<DetectionSink>, tempfile::TempDir) {
            let dir = tempfile::tempdir().unwrap();
            let sink = Arc::new(
                DetectionSink::new(
                    rules::RuleState::new(),
                    SinkStorage {
                        events_path: Some(dir.path().join("events.jsonl")),
                        ..SinkStorage::new(
                            dir.path().join("alerts.ndjson"),
                            dir.path().join("content"),
                            dir.path().join("ml-registry"),
                        )
                    },
                )
                .unwrap(),
            );
            (sink, dir)
        }

        fn odd_hour_alerts(sink: &DetectionSink, hour_utc: u64) -> usize {
            let event = schema::AuthEvent {
                target_user: "mallory".into(),
                meta: schema::EventMeta {
                    timestamp_ns: FRIDAY_2026_10_30_MIDNIGHT_UTC_NS + hour_utc * NANOS_PER_HOUR,
                    ..schema::fixtures::meta()
                },
                ..schema::fixtures::auth()
            };
            sink.auth_alerts_for_test(&event)
                .iter()
                .filter(|a| a.message.contains("outside the working hours"))
                .count()
        }

        /// Zone only: UTC+9 (no daylight saving). 12:00 UTC is 21:00 on the host, after the
        /// working day; 02:00 UTC is 11:00, inside it. Each hour has its own sink.
        #[test]
        fn the_platform_zone_alone_turns_odd_hour_logon_on() {
            let tz = super::super::localzone::TzGuard::new();
            tz.set("JST-9");

            let (late, _late_dir) = fresh_sink();
            apply_detection(&late, &config::DetectionConfig::default());
            assert_eq!(odd_hour_alerts(&late, 12), 1, "21:00 host time");

            let (morning, _morning_dir) = fresh_sink();
            apply_detection(&morning, &config::DetectionConfig::default());
            assert_eq!(odd_hour_alerts(&morning, 2), 0, "11:00 host time");
        }

        /// The same zone and an operator offset of UTC-5: the offset decides. 12:00 UTC is
        /// 07:00 on the host (inside the working day), 02:00 UTC is 21:00 the day
        /// before.
        #[test]
        fn an_operator_utc_offset_overrides_the_platform_zone() {
            let tz = super::super::localzone::TzGuard::new();
            tz.set("JST-9");
            let operator = config::DetectionConfig {
                utc_offset_minutes: Some(-300),
                ..config::DetectionConfig::default()
            };

            let (noon, _noon_dir) = fresh_sink();
            apply_detection(&noon, &operator);
            assert_eq!(odd_hour_alerts(&noon, 12), 0, "07:00 host time");

            let (night, _night_dir) = fresh_sink();
            apply_detection(&night, &operator);
            assert_eq!(odd_hour_alerts(&night, 2), 1, "21:00 host time");
        }
    }
}
