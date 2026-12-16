//! The health-beacon counters that come from outside the sink's rarity statistics, the spool and
//! the silence monitor (#863): how many times the watchdog restarted the agent, how many
//! tamper-class alerts there were, what the Linux parent-image cache's cap dropped, what the Linux
//! eBPF probes lost to full ring buffers, and how many alerts `alerts.ndjson` did not get.
//!
//! What counts as a tamper event, stated plainly: an alert the agent's own monitors raise through
//! [`pipeline::sink::DetectionSink::emit_tamper`] (a sensor confirmed silent, a shipped binary or its
//! signed manifest that no longer verifies), plus the self-protection events the watchdog reported
//! (service definition drift, a binary that no longer matches its pinned hash). It does **not**
//! include a rule detecting tampering with a protected resource (that is an ordinary detection),
//! nor a `SIGKILL` of the agent: the agent cannot report its own death, and the restarted agent
//! shows it as one more `watchdog_restarts`.

#![cfg_attr(not(any(target_os = "linux", windows)), allow(dead_code))]

use std::sync::Arc;

use config::identity::{WATCHDOG_RESTARTS_ENV, WATCHDOG_TAMPER_EVENTS_ENV};
use health::{HostCounters, HostCountersSource};
use pipeline::sink::DetectionSink;

/// What the watchdog told this agent at spawn. Zero when the agent runs without a watchdog, and
/// for a variable that is missing or is not a number: a beacon must not fail over a bad variable.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct WatchdogReport {
    pub(crate) restarts: u64,
    pub(crate) tamper_events: u64,
}

impl WatchdogReport {
    pub(crate) fn from_env() -> Self {
        Self::from_lookup(|name| std::env::var(name).ok())
    }

    fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Self {
        let number = |name: &str| {
            get(name)
                .and_then(|value| value.trim().parse::<u64>().ok())
                .unwrap_or(0)
        };
        Self {
            restarts: number(WATCHDOG_RESTARTS_ENV),
            tamper_events: number(WATCHDOG_TAMPER_EVENTS_ENV),
        }
    }
}

/// The Linux eBPF sensor's own loss totals, cumulative since it started.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EbpfSensorTotals {
    /// Parent-image cache entries the cap dropped while their process was alive (#863).
    pub(crate) parent_image_evicted_live: u64,
    /// Entries the cap dropped whose process had already exited.
    pub(crate) parent_image_evicted_dead: u64,
    /// Events lost to full ring buffers, every ring (#335), the uprobe sensor's included (#89).
    pub(crate) ring_dropped: u64,
    /// The part of it lost from the exec ring.
    pub(crate) exec_ring_dropped: u64,
    /// Exit-built syscall events dropped because the exit could not be paired with the entry (#89).
    pub(crate) syscall_exit_dropped: u64,
}

/// Reads the [`EbpfSensorTotals`]. Linux eBPF only: the audit fallback and other platforms give
/// none, and their totals read zero.
pub(crate) type EbpfSensorTotalsReader = Box<dyn Fn() -> EbpfSensorTotals + Send + Sync>;

/// What the Windows ETW sensor's caches and queues shed (#178), and what became of the process
/// starts whose command line could not be read from the process. Zero where there is no such
/// sensor.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct EtwShedCounts {
    pub(crate) pid_cache_evicted: u64,
    pub(crate) silo_evicted: u64,
    pub(crate) marks_dropped: u64,
    pub(crate) quarantine_unremembered: u64,
    pub(crate) registry_unresolved_writes: u64,
    pub(crate) registry_keys_evicted: u64,
    pub(crate) registry_names_truncated: u64,
    pub(crate) cmdlines_from_creation: u64,
    pub(crate) cmdlines_lost: u64,
    pub(crate) creation_cmdlines_shed: u64,
}

/// Reads the [`EtwShedCounts`]. Windows only: other platforms pass none.
pub(crate) type EtwShedReader = Box<dyn Fn() -> EtwShedCounts + Send + Sync>;

/// The agent's [`HostCountersSource`]: the sink's tamper count, what the watchdog reported, and
/// the sensor's loss totals when the platform has them.
pub(crate) struct AgentHostCounters {
    sink: Arc<DetectionSink>,
    watchdog: WatchdogReport,
    ebpf_totals: Option<EbpfSensorTotalsReader>,
    reorder: Option<pipeline::reorder::ReorderCounters>,
    etw_shed: Option<EtwShedReader>,
}

impl AgentHostCounters {
    /// The counters every platform has. A platform sensor's own totals are added with
    /// `with_ebpf_sensor_totals` (Linux) or `with_etw_shed_reader` (Windows). Plain text, not
    /// links: each builder exists only on its platform, so a link would break the other's docs.
    pub(crate) fn new(sink: Arc<DetectionSink>, watchdog: WatchdogReport) -> Self {
        Self {
            sink,
            watchdog,
            ebpf_totals: None,
            reorder: None,
            etw_shed: None,
        }
    }

    /// Reports what the reordering stage in front of the Linux primary sensor could not order.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn with_reorder_counters(
        mut self,
        counters: pipeline::reorder::ReorderCounters,
    ) -> Self {
        self.reorder = Some(counters);
        self
    }

    /// Reports what `read` says the Linux eBPF sensor lost.
    #[cfg(any(target_os = "linux", test))]
    pub(crate) fn with_ebpf_sensor_totals(mut self, read: EbpfSensorTotalsReader) -> Self {
        self.ebpf_totals = Some(read);
        self
    }

    /// Reports what `read` says the Windows ETW sensor shed.
    #[cfg(any(windows, test))]
    pub(crate) fn with_etw_shed_reader(mut self, read: EtwShedReader) -> Self {
        self.etw_shed = Some(read);
        self
    }

    /// Reports what the Windows ETW sensor counted into `shedding`.
    #[cfg(windows)]
    pub(crate) fn with_etw_shedding(self, shedding: sensor_windows::EtwShedding) -> Self {
        self.with_etw_shed_reader(Box::new(move || EtwShedCounts {
            pid_cache_evicted: shedding.pid_cache_evicted(),
            silo_evicted: shedding.silo_evicted(),
            marks_dropped: shedding.marks_dropped(),
            quarantine_unremembered: shedding.quarantine_unremembered(),
            registry_unresolved_writes: shedding.registry_unresolved_writes(),
            registry_keys_evicted: shedding.registry_keys_evicted(),
            registry_names_truncated: shedding.registry_names_truncated(),
            cmdlines_from_creation: shedding.cmdlines_from_creation(),
            cmdlines_lost: shedding.cmdlines_lost(),
            creation_cmdlines_shed: shedding.creation_cmdlines_shed(),
        }))
    }
}

impl HostCountersSource for AgentHostCounters {
    fn host_counters(&self) -> HostCounters {
        let sensor = self
            .ebpf_totals
            .as_ref()
            .map_or_else(EbpfSensorTotals::default, |read| read());
        let etw_shed = self
            .etw_shed
            .as_ref()
            .map(|read| read())
            .unwrap_or_default();
        let (web_shell, udp_send) = self.sink.correlator_shedding();
        let (ioc_indicators, ioc_findings, ioc_cooled_down) = self.sink.ioc_counts();
        let (ioc_own_skipped, ioc_sibling_skipped) = self.sink.ioc_own_skips();
        HostCounters {
            watchdog_restarts: self.watchdog.restarts,
            tamper_events: self
                .sink
                .tamper_events()
                .saturating_add(self.watchdog.tamper_events),
            parent_image_evicted_live: sensor.parent_image_evicted_live,
            parent_image_evicted_dead: sensor.parent_image_evicted_dead,
            ioc_indicators,
            ioc_findings,
            ioc_cooled_down,
            ioc_own_skipped,
            ioc_sibling_skipped,
            alerts_dropped: self.sink.alert_log().dropped_writes(),
            ring_dropped: sensor.ring_dropped,
            exec_ring_dropped: sensor.exec_ring_dropped,
            syscall_exit_dropped: sensor.syscall_exit_dropped,
            reorder_late: self.reorder.as_ref().map_or(0, |counters| counters.late()),
            reorder_forced: self
                .reorder
                .as_ref()
                .map_or(0, |counters| counters.forced()),
            etw_pid_cache_evicted: etw_shed.pid_cache_evicted,
            etw_silo_evicted: etw_shed.silo_evicted,
            etw_marks_dropped: etw_shed.marks_dropped,
            etw_quarantine_unremembered: etw_shed.quarantine_unremembered,
            etw_registry_unresolved_writes: etw_shed.registry_unresolved_writes,
            etw_registry_keys_evicted: etw_shed.registry_keys_evicted,
            etw_registry_names_truncated: etw_shed.registry_names_truncated,
            etw_cmdlines_from_creation: etw_shed.cmdlines_from_creation,
            etw_cmdlines_lost: etw_shed.cmdlines_lost,
            etw_creation_cmdlines_shed: etw_shed.creation_cmdlines_shed,
            web_shell_pending_overflow: web_shell.pending_overflow,
            web_shell_requests_evicted: web_shell.requests_evicted,
            web_shell_late_window_expired: web_shell.late_window_expired,
            udp_send_repeats_suppressed: udp_send.repeats_suppressed,
            udp_send_flows_evicted: udp_send.flows_evicted,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;

    use pipeline::sink::SinkStorage;

    use super::*;

    fn lookup(vars: &[(&str, &str)]) -> impl Fn(&str) -> Option<String> {
        let map: HashMap<String, String> = vars
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect();
        move |name| map.get(name).cloned()
    }

    #[test]
    fn without_a_watchdog_both_counts_are_zero() {
        assert_eq!(
            WatchdogReport::from_lookup(lookup(&[])),
            WatchdogReport::default()
        );
    }

    #[test]
    fn the_watchdogs_numbers_are_read_whitespace_trimmed() {
        let report = WatchdogReport::from_lookup(lookup(&[
            (WATCHDOG_RESTARTS_ENV, " 3 "),
            (WATCHDOG_TAMPER_EVENTS_ENV, "5"),
        ]));
        assert_eq!(
            report,
            WatchdogReport {
                restarts: 3,
                tamper_events: 5
            }
        );
    }

    #[test]
    fn a_variable_that_is_not_a_number_counts_as_zero_without_touching_the_other() {
        for bad in ["", "abc", "-1", "1.5", "99999999999999999999999"] {
            let report = WatchdogReport::from_lookup(lookup(&[
                (WATCHDOG_RESTARTS_ENV, bad),
                (WATCHDOG_TAMPER_EVENTS_ENV, "7"),
            ]));
            assert_eq!(
                report,
                WatchdogReport {
                    restarts: 0,
                    tamper_events: 7
                },
                "{bad:?}"
            );
        }
    }

    fn sink(name: &str) -> Arc<DetectionSink> {
        let dir = std::env::temp_dir().join(format!("host-counters-{name}-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        std::fs::create_dir_all(&dir).unwrap();
        Arc::new(
            DetectionSink::new(
                rules::RuleState::new(),
                SinkStorage::new(
                    dir.join("alerts.ndjson"),
                    dir.join("content"),
                    dir.join("ml-registry"),
                ),
            )
            .unwrap(),
        )
    }

    #[test]
    fn tamper_events_add_the_agents_own_to_the_watchdogs() {
        let sink = sink("sum");
        sink.emit_tamper("T1562", "sensor silent");
        sink.emit_tamper("T1601", "binary swapped");
        sink.emit("T1059", "an ordinary alert");
        let counters = AgentHostCounters::new(
            sink,
            WatchdogReport {
                restarts: 2,
                tamper_events: 5,
            },
        )
        .host_counters();

        assert_eq!(
            counters.tamper_events, 7,
            "2 raised here, 5 reported by the watchdog"
        );
        assert_eq!(counters.watchdog_restarts, 2);
    }

    #[test]
    fn the_ioc_counters_follow_the_loaded_set_and_what_it_matched() {
        let dir = std::env::temp_dir().join(format!("host-counters-ioc-{}", std::process::id()));
        std::fs::remove_dir_all(&dir).ok();
        let feeds = dir.join("content").join("ioc");
        std::fs::create_dir_all(&feeds).unwrap();
        std::fs::write(feeds.join("f.txt"), "ip:203.0.113.9\nip:203.0.113.10\n").unwrap();
        let sink = Arc::new(
            DetectionSink::new(
                rules::RuleState::new(),
                SinkStorage::new(
                    dir.join("alerts.ndjson"),
                    dir.join("content"),
                    dir.join("ml-registry"),
                ),
            )
            .unwrap(),
        );
        use schema::sensor::EventSink as _;
        let counters = AgentHostCounters::new(Arc::clone(&sink), WatchdogReport::default());
        let ioc = |c: HostCounters| (c.ioc_indicators, c.ioc_findings, c.ioc_cooled_down);
        assert_eq!(ioc(counters.host_counters()), (2, 0, 0));

        for ts in [1_000, 2_000] {
            sink.on_event(schema::Event::Connect(schema::ConnectEvent {
                meta: schema::EventMeta {
                    timestamp_ns: ts,
                    ..schema::fixtures::meta()
                },
                daddr: "203.0.113.9".parse().unwrap(),
                dport: 443,
            }));
        }
        assert_eq!(ioc(counters.host_counters()), (2, 1, 1));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn the_sensor_totals_reach_their_own_fields_and_are_zero_where_the_platform_has_none() {
        let with = AgentHostCounters::new(sink("evict"), WatchdogReport::default())
            .with_ebpf_sensor_totals(Box::new(|| EbpfSensorTotals {
                parent_image_evicted_live: 13,
                parent_image_evicted_dead: 209_000,
                ring_dropped: 51_064_213,
                exec_ring_dropped: 7,
                syscall_exit_dropped: 12,
            }))
            .host_counters();
        assert_eq!(
            (
                with.parent_image_evicted_live,
                with.parent_image_evicted_dead,
                with.ring_dropped,
                with.exec_ring_dropped,
                with.syscall_exit_dropped
            ),
            (13, 209_000, 51_064_213, 7, 12)
        );

        let without =
            AgentHostCounters::new(sink("none"), WatchdogReport::default()).host_counters();
        assert_eq!(
            (
                without.parent_image_evicted_live,
                without.parent_image_evicted_dead,
                without.ring_dropped,
                without.exec_ring_dropped,
                without.syscall_exit_dropped
            ),
            (0, 0, 0, 0, 0)
        );
    }

    #[test]
    fn what_the_reordering_stage_could_not_order_reaches_the_counters() {
        use schema::sensor::EventSink as _;

        let at = |timestamp_ns: u64| {
            let mut exec = schema::fixtures::exec();
            exec.meta.timestamp_ns = timestamp_ns;
            schema::Event::Exec(exec)
        };
        let detection = sink("reorder");
        let reorder = pipeline::reorder::ReorderCounters::default();
        let ordered = pipeline::reorder::ReorderingSink::new(Arc::clone(&detection))
            .counting_into(reorder.clone());
        let counters = AgentHostCounters::new(detection, WatchdogReport::default())
            .with_reorder_counters(reorder);
        assert_eq!(counters.host_counters().reorder_late, 0);

        // The third event is 295 ms older than one already seen: past the hold.
        for timestamp_ms in [10, 300, 5] {
            ordered.on_event(at(timestamp_ms * 1_000_000));
        }
        let host = counters.host_counters();
        assert_eq!((host.reorder_late, host.reorder_forced), (1, 0));
    }

    #[test]
    fn an_alert_log_that_writes_every_alert_reports_none_dropped() {
        let sink = sink("alerts-dropped");
        sink.emit("T1059", "an ordinary alert");
        let counters = AgentHostCounters::new(sink, WatchdogReport::default()).host_counters();
        assert_eq!(counters.alerts_dropped, 0);
    }

    #[test]
    fn a_sink_that_shed_nothing_reports_zero_correlator_counters() {
        let sink = sink("correlator-shed-zero");
        let counters = AgentHostCounters::new(sink, WatchdogReport::default()).host_counters();
        assert_eq!(
            [
                counters.web_shell_pending_overflow,
                counters.web_shell_requests_evicted,
                counters.web_shell_late_window_expired,
                counters.udp_send_repeats_suppressed,
                counters.udp_send_flows_evicted,
            ],
            [0; 5]
        );
    }

    /// The ETW shedding counts, in beacon order.
    fn etw_shed(counters: &HostCounters) -> [u64; 10] {
        [
            counters.etw_pid_cache_evicted,
            counters.etw_silo_evicted,
            counters.etw_marks_dropped,
            counters.etw_quarantine_unremembered,
            counters.etw_registry_unresolved_writes,
            counters.etw_registry_keys_evicted,
            counters.etw_registry_names_truncated,
            counters.etw_cmdlines_from_creation,
            counters.etw_cmdlines_lost,
            counters.etw_creation_cmdlines_shed,
        ]
    }

    #[test]
    fn without_an_etw_shed_reader_the_etw_counters_read_zero() {
        let counters = AgentHostCounters::new(sink("etw-shed-none"), WatchdogReport::default())
            .host_counters();
        assert_eq!(etw_shed(&counters), [0; 10]);
    }

    #[test]
    fn the_etw_shed_reader_feeds_the_counters() {
        let counters = AgentHostCounters::new(sink("etw-shed"), WatchdogReport::default())
            .with_etw_shed_reader(Box::new(|| EtwShedCounts {
                pid_cache_evicted: 1,
                silo_evicted: 2,
                marks_dropped: 3,
                quarantine_unremembered: 4,
                registry_unresolved_writes: 5,
                registry_keys_evicted: 6,
                registry_names_truncated: 7,
                cmdlines_from_creation: 8,
                cmdlines_lost: 9,
                creation_cmdlines_shed: 10,
            }))
            .host_counters();
        assert_eq!(etw_shed(&counters), [1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    }

    #[test]
    fn a_sum_that_would_overflow_saturates() {
        let sink = sink("sat");
        sink.emit_tamper("T1562", "x");
        let counters = AgentHostCounters::new(
            sink,
            WatchdogReport {
                restarts: 0,
                tamper_events: u64::MAX,
            },
        )
        .host_counters();
        assert_eq!(counters.tamper_events, u64::MAX);
    }
}
