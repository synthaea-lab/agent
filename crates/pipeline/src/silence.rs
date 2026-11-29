//! Sensor-silence detection (issue #71) — wires `tamper::heartbeat`'s already-tested
//! primitives into the agent: each sensor pulses a [`SensorHeartbeat`] as it
//! processes events, a dedicated thread polls a shared [`SilenceMonitor`] and turns
//! every stall it confirms into a real alert (not just a health-beacon metric), and
//! [`SilenceHealthSource`] feeds the same monitor's live snapshot to the existing
//! health beacon (#134) in place of `health::NoopSensorHealth`.
//!
//! "Silence is a detection": an attacker who detaches a sensor (stops an eBPF
//! program, kills the netlink poller thread's ability to make progress) without
//! killing the agent process leaves no crash for the watchdog to catch — this is
//! what catches that instead. See `tamper::heartbeat`'s own doc for the F-2 lesson
//! this generalizes and the honest limitation repeated on [`PulsingSink`] below.

use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use health::SensorHealthSource;
use schema::{Event, sensor::EventSink};
use tamper::heartbeat::{SensorHeartbeat, SilenceMonitor};
use workers::sync::LockExt;

use crate::sink::DetectionSink;

/// How often the dedicated monitor thread checks every registered heartbeat against
/// its deadline. Independent of the health beacon's own (much longer) cadence —
/// silence should turn into an alert quickly, not wait for the next beacon tick.
pub const POLL_INTERVAL: Duration = Duration::from_secs(10);

/// Wraps an inner [`EventSink`], pulsing `heartbeat` before forwarding every event.
///
/// Honest limitation (matches `tamper::heartbeat`'s own doc): the eBPF sensor has
/// no self-generated canary the way the Windows ETW sensor's periodic temp-file
/// write does (audit F-2), so this can only prove "this sensor produced nothing for
/// a whole deadline window" — on a genuinely idle host that is indistinguishable
/// from a detached probe. Real hosts are not perfectly idle (cron, the agent's own
/// activity, incidental network traffic), so the deadline is set generously rather
/// than tightened with a synthetic canary, which is tracked as a gap, not solved
/// here.
pub struct PulsingSink<S> {
    inner: S,
    heartbeat: SensorHeartbeat,
}

impl<S> PulsingSink<S> {
    /// Wraps `inner` so every event it receives also pulses `heartbeat`.
    pub fn new(inner: S, heartbeat: SensorHeartbeat) -> Self {
        Self { inner, heartbeat }
    }
}

impl<S: EventSink> EventSink for PulsingSink<S> {
    fn on_event(&self, event: Event) {
        self.heartbeat.pulse();
        self.inner.on_event(event);
    }
}

/// Whether a best-effort source is down right now (#878, #879): its socket failed, or it
/// could not be opened at all. This is not silence. A [`SensorHeartbeat`] going quiet is
/// read as tampering (T1562); a source that is down for a reason the agent knows is reported
/// through the health beacon instead, as a sensor that is `silent`, so the fleet page shows
/// the host as degraded without an alert that says someone killed the source.
#[derive(Clone)]
pub struct SourceStatus {
    name: &'static str,
    down: Arc<AtomicBool>,
}

// Only the Linux AVC reader marks a source down (#878, #879).
impl SourceStatus {
    /// A source called `name`, up until told otherwise.
    #[must_use]
    pub fn new(name: &'static str) -> Self {
        Self {
            name,
            down: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Records whether the source is down.
    pub fn set_down(&self, down: bool) {
        self.down.store(down, Ordering::SeqCst);
    }

    /// Whether the source is down right now.
    #[must_use]
    pub fn is_down(&self) -> bool {
        self.down.load(Ordering::SeqCst)
    }
}

/// Feeds a shared [`SilenceMonitor`]'s current snapshot to the health beacon
/// (#134) — a real replacement for `health::NoopSensorHealth` — plus any best-effort source
/// that is down ([`SourceStatus`]).
pub struct SilenceHealthSource {
    monitor: Arc<Mutex<SilenceMonitor>>,
    sources: Vec<SourceStatus>,
}

impl SilenceHealthSource {
    /// The health view of `monitor` and of the best-effort `sources`.
    #[must_use]
    pub fn new(monitor: Arc<Mutex<SilenceMonitor>>, sources: Vec<SourceStatus>) -> Self {
        Self { monitor, sources }
    }
}

impl SensorHealthSource for SilenceHealthSource {
    fn sensor_health(&self) -> Vec<schema::SensorHealth> {
        let mut health = self.monitor.lock_recovering().sensor_health();
        for source in self.sources.iter().filter(|s| s.is_down()) {
            // A source that is registered with the monitor too (its thread is alive, working to
            // recover) keeps its one entry, now silent; one never started gets an entry of its own.
            match health.iter_mut().find(|h| h.name == source.name) {
                Some(entry) => entry.silent = true,
                None => health.push(schema::SensorHealth {
                    name: source.name.to_owned(),
                    pulse_count: 0,
                    silent: true,
                }),
            }
        }
        health
    }
}

/// One poll of the monitor: every newly confirmed silence becomes a tamper alert, which the health
/// beacon counts (#863).
fn poll_and_emit(monitor: &Mutex<SilenceMonitor>, sink: &DetectionSink, now_ns: u64) {
    let verdicts = monitor.lock_recovering().poll(now_ns);
    for verdict in verdicts {
        sink.emit_tamper("T1562", &verdict.message());
    }
}

/// Spawns the thread that polls `monitor` on [`POLL_INTERVAL`] and turns every
/// newly confirmed [`tamper::heartbeat::SilenceVerdict`] into a real alert through
/// `sink.emit` — the same `alerts.ndjson` line shape as any rule/correlator/Sigma
/// finding (issue #71's "Done when: stopping a sensor... produces a local alert").
/// Runs until the process exits, same as every other background worker in
/// `commands::linux` (no `Sensor::stop`-style shutdown exists for `agent run` today).
///
/// # Errors
///
/// When the thread cannot be spawned.
pub fn spawn_monitor(
    monitor: Arc<Mutex<SilenceMonitor>>,
    sink: Arc<DetectionSink>,
) -> std::io::Result<()> {
    workers::spawn::spawn_named("sensor-silence", move || {
        loop {
            std::thread::sleep(POLL_INTERVAL);
            poll_and_emit(&monitor, &sink, schema::time::now_ns());
        }
    })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::sink::SinkStorage;

    fn alert_sink(dir: &std::path::Path) -> DetectionSink {
        DetectionSink::new(
            rules::RuleState::new(),
            SinkStorage::new(
                dir.join("alerts.ndjson"),
                dir.join("content"),
                dir.join("ml-registry"),
            ),
        )
        .unwrap()
    }

    #[test]
    fn a_sensor_confirmed_silent_is_a_tamper_alert_that_is_counted() {
        let dir = std::env::temp_dir().join(format!("silence-tamper-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        let sink = alert_sink(&dir);
        let mut monitor = SilenceMonitor::new();
        monitor.register(SensorHeartbeat::new("test-sensor"), 1_000, 0);
        let monitor = Mutex::new(monitor);

        poll_and_emit(&monitor, &sink, 500);
        assert_eq!(
            sink.tamper_events(),
            0,
            "before the deadline there is nothing to report"
        );

        poll_and_emit(&monitor, &sink, 2_000_000);
        assert_eq!(sink.tamper_events(), 1);
        let alerts = std::fs::read_to_string(dir.join("alerts.ndjson")).unwrap();
        assert!(
            alerts.contains("T1562") && alerts.contains("test-sensor"),
            "alerts: {alerts}"
        );

        poll_and_emit(&monitor, &sink, 4_000_000);
        assert_eq!(
            sink.tamper_events(),
            1,
            "a silence already reported is not reported again"
        );
        std::fs::remove_dir_all(&dir).ok();
    }

    struct CountingSink(Arc<AtomicUsize>);

    impl EventSink for CountingSink {
        fn on_event(&self, _event: Event) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn exec_event() -> Event {
        Event::Exec(schema::ExecEvent {
            meta: schema::EventMeta {
                pid: 1,
                ..schema::fixtures::meta()
            },
            ..schema::fixtures::exec()
        })
    }

    #[test]
    fn pulsing_sink_pulses_and_forwards() {
        let count = Arc::new(AtomicUsize::new(0));
        let heartbeat = SensorHeartbeat::new("test-sensor");
        let pulsing = PulsingSink::new(CountingSink(count.clone()), heartbeat.clone());

        pulsing.on_event(exec_event());
        pulsing.on_event(exec_event());

        assert_eq!(
            count.load(Ordering::Relaxed),
            2,
            "events must still reach the inner sink"
        );
        assert_eq!(
            heartbeat.pulse_count(),
            2,
            "each event must pulse the heartbeat"
        );
    }

    #[test]
    fn silence_health_source_reflects_the_shared_monitor() {
        let monitor = Arc::new(Mutex::new(SilenceMonitor::new()));
        let hb = SensorHeartbeat::new("linux-ebpf");
        monitor.lock().unwrap().register(hb.clone(), 1, 0);
        hb.pulse();

        let source = SilenceHealthSource::new(monitor, Vec::new());
        let health = source.sensor_health();
        assert_eq!(health.len(), 1);
        assert_eq!(health[0].name, "linux-ebpf");
        assert_eq!(health[0].pulse_count, 1);
    }

    #[test]
    fn a_source_that_is_up_adds_nothing_to_the_beacon() {
        let monitor = Arc::new(Mutex::new(SilenceMonitor::new()));
        let status = SourceStatus::new("linux-avc");
        let source = SilenceHealthSource::new(monitor, vec![status]);
        assert!(source.sensor_health().is_empty());
    }

    #[test]
    fn a_source_that_never_started_is_reported_silent_under_its_own_name() {
        // #879: AvcReader::open failed, so no heartbeat was ever registered for it.
        let monitor = Arc::new(Mutex::new(SilenceMonitor::new()));
        let status = SourceStatus::new("linux-avc");
        status.set_down(true);
        let source = SilenceHealthSource::new(monitor, vec![status]);
        let health = source.sensor_health();
        assert_eq!(health.len(), 1);
        assert_eq!(health[0].name, "linux-avc");
        assert_eq!(health[0].pulse_count, 0);
        assert!(health[0].silent);
    }

    #[test]
    fn a_registered_source_that_is_down_stays_one_entry_and_turns_silent() {
        // #878: the reader's thread is alive and pulsing while it reopens, so the monitor
        // does not call it silent; the beacon still must.
        let monitor = Arc::new(Mutex::new(SilenceMonitor::new()));
        let hb = SensorHeartbeat::new("linux-avc");
        monitor
            .lock()
            .unwrap()
            .register(hb.clone(), u64::MAX / 2, 0);
        hb.pulse();
        let status = SourceStatus::new("linux-avc");
        let source = SilenceHealthSource::new(monitor, vec![status.clone()]);

        assert!(!source.sensor_health()[0].silent);
        status.set_down(true);
        let health = source.sensor_health();
        assert_eq!(health.len(), 1, "no second entry under the same name");
        assert!(health[0].silent);
        assert_eq!(health[0].pulse_count, 1);

        status.set_down(false);
        assert!(!source.sensor_health()[0].silent, "recovery clears it");
    }

    #[test]
    fn a_monitor_poisoned_by_a_panicking_thread_still_reports_sensor_health() {
        let mut monitor = SilenceMonitor::new();
        monitor.register(SensorHeartbeat::new("test-sensor"), 1_000, 0);
        let monitor = Arc::new(Mutex::new(monitor));
        let held = Arc::clone(&monitor);
        let _ = std::thread::spawn(move || {
            let _guard = held.lock().unwrap();
            panic!("poison the silence monitor while holding it");
        })
        .join();
        assert!(monitor.is_poisoned());
        let health = SilenceHealthSource::new(Arc::clone(&monitor), Vec::new()).sensor_health();
        assert_eq!(health.len(), 1);
        assert_eq!(health[0].name, "test-sensor");
        assert!(!monitor.is_poisoned());
    }
}
