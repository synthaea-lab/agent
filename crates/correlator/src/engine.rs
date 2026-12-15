//! The engine: receives events from the sensor, feeds the bus, evaluates the
//! co-occurrence rules and the Bayesian belief, and emits alerts.

use std::{collections::VecDeque, time::Duration};

use event_window::{EventBus, same_generation};
use schema::{Event, EventMeta, ExecEvent, HttpRequestEvent, detection::Severity};
use store::BoundedMap;

use crate::{
    bayes::{
        BAYES_THRESHOLD, BeliefState, BeliefTerms, apply_ml_llr, apply_rarity_llr, update_belief,
    },
    behavior::BehaviorVector,
    event::is_correlated,
    rules::{
        CorrelationAlert, WEB_SHELL_GRACE_NS, WEB_SHELL_LATE_REQUEST_NS, rule_assembly_connect,
        rule_assembly_smb, rule_connect_filewrite, rule_credential_read_external_egress,
        rule_dns_exfil, rule_exec_smb, rule_external_connect_persistence,
        rule_spawn_connect_filewrite, rule_temp_exec_external_egress, rule_web_request_shell,
        web_request_is_after_shell, web_request_key,
    },
    udp_flows::{UdpFlowGate, UdpSendShedding},
};

/// Why [`CorrelationEngine::update_belief_with_ml`] could not add an ML score.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum MlUpdateError {
    /// The bus holds no event for this incarnation of the pid.
    #[error("no event for pid {pid} in the correlation window")]
    UnknownPid {
        /// The pid the score was for.
        pid: u32,
    },
    /// The pid's entity has no belief for this incarnation of its parent.
    #[error("no belief for the entity of pid {pid}")]
    NoBelief {
        /// The pid the score was for.
        pid: u32,
    },
}

/// Processes excluded from the correlation engine — legitimate system activity that
/// generates noise (spawn + connection) under normal conditions. Same logic as the
/// exclusion lists in `rules`, applied here at the correlation level.
const IGNORED: &[&str] = &[
    "svchost.exe",
    "SearchProtocolHost.exe",
    "MsMpEng.exe",
    "WmiPrvSE.exe",
    "taskhostw.exe",
    "backgroundTaskHost.exe",
    "RuntimeBroker.exe",
    "WindowsPackageManagerServer.exe",
    "SoftLandingTask.exe",
    "msedge.exe",
    "conhost.exe",
    // FPs observed during the NjRAT capture on 2026-08-28:
    "CrossDeviceServ", // CrossDeviceService.exe — Microsoft STUN/WebRTC, legitimate beaconing
    "SecurityHealthH", // SecurityHealthHost.exe — Defender health, frequent respawn
    "System",          // pid=4, Windows kernel — native NetBIOS/NBT
    // FPs observed during the FileOpen test on 2026-08-31:
    "MoUsoCoreWorker", // Windows Update orchestrator — accesses OneSettings/UpdateStore in a loop
    "backgroundTaskH", // backgroundTaskHost.exe truncated by ETW — ContentDelivery/Spotlight
    "nordvpn-service", // NordVPN service — legitimate connections to VPN servers
    // FPs observed in the Windows 11 lab on 2026-11-28, minutes after boot, with no user action:
    "MicrosoftEdgeUpdate.exe", // Edge's updater, as SYSTEM from a scheduled task
    "AppHostRegistrationVerifier.exe", // verifies app-to-website links against each site
    "MpCmdRun.exe", // Defender's command-line tool, run by its own tasks after a platform update
];

fn is_ignored(comm: &str) -> bool {
    let name = comm.rsplit('\\').next().unwrap_or(comm);
    IGNORED
        .iter()
        .any(|&ignore| name.eq_ignore_ascii_case(ignore))
}

/// Comms excluded from the BAYES alert specifically (issue #212, Alpine lab,
/// 2026-09-18) — narrower than `IGNORED`: these still run through the
/// co-occurrence rules normally (e.g. a wget-driven download+exec chain is
/// still a legitimate `rules` detection target), only the Bayesian alert is
/// suppressed. Guarded by the same masquerade check as `IGNORED` — a payload
/// renamed to one of these names from an untrusted path keeps full scoring.
///
/// wget: a bare `wget -T 3 -O /dev/null http://1.1.1.1/` alone produced
/// `log_odds`=5.33 (P=100%) — `time_exec_to_connect_ms` (quick connect after
/// spawn) and `dest_is_external` fire on any CLI network tool, not just
/// beaconing malware.
/// chronyd: Alpine's stock NTP daemon — periodic external resync connects hit
/// the same features on default, zero-user-action system activity
/// (`log_odds` up to 2.90, P=95%; the process was never invoked by the
/// tester).
const BAYES_NAME_EXCLUSIONS: &[&str] = &["wget", "chronyd"];

struct Stamped<T> {
    generation: Option<u64>,
    value: T,
}

impl<T> Stamped<T> {
    fn current(&self, generation: Option<u64>) -> bool {
        same_generation(self.generation, generation)
    }
}

/// The logical entity a belief is kept for: `(ppid, comm)`, plus the incarnation of
/// that parent. When the pid is not known from an `ExecEvent`, `ppid` holds the pid
/// itself and `parent_generation` that pid's own incarnation.
#[derive(Clone)]
struct EntityRef {
    ppid: u32,
    comm: String,
    parent_generation: Option<u64>,
}

impl EntityRef {
    fn id(&self) -> (u32, String) {
        (self.ppid, self.comm.clone())
    }
}

fn is_bayes_excluded(comm: &str) -> bool {
    let name = comm.rsplit('\\').next().unwrap_or(comm);
    BAYES_NAME_EXCLUSIONS
        .iter()
        .any(|&excluded| name.eq_ignore_ascii_case(excluded))
}

/// Main entry point. Receives events from the sensor, stores them in the bus,
/// and evaluates the co-occurrence rules over the current window.
pub struct CorrelationEngine {
    bus: EventBus,
    window_ns: u64,
    /// Greatest observation timestamp seen by this engine; out-of-order delivery must not
    /// move a pending web-shell grace period backwards.
    web_shell_watermark_ns: u64,
    /// At most 256 shell contexts await an initial or late access-log alert.
    pending_web_shells: VecDeque<PendingWebShell>,
    /// Recent access-log requests retained for request-before-shell delivery order.
    /// This avoids rebuilding/scanning the full telemetry bus when a shell arrives.
    recent_web_requests: VecDeque<HttpRequestEvent>,
    /// What the bounded web-shell state had to drop (CLAUDE.md: bounded and observable).
    web_shell_shedding: WebShellShedding,
    /// One `UdpSend` per flow per second reaches the bus: a datagram is an event.
    udp_flows: UdpFlowGate,
    /// Bayesian beliefs per entity (ppid, comm), LRU-bounded (`store::BoundedMap`) —
    /// the old iteration's unbounded `HashMap` was a documented known limitation.
    /// Keyed by (ppid, comm), not pid: survives respawns.
    ///
    /// The stamp on each entry is the **parent's** incarnation
    /// ([`EntityRef::parent_generation`], #592): a recycled parent pid that spawns a
    /// child of the same `comm` is a new entity and must not inherit the old
    /// parent's belief. Handled by [`Self::belief_or_insert`] / [`Self::belief_mut`].
    beliefs: BoundedMap<(u32, String), Stamped<BeliefState>>,
    /// pid → entity mapping populated by `ExecEvents`, LRU-bounded.
    /// Lets `ConnectEvents` (ppid=0) find the right entity key.
    pid_entities: BoundedMap<u32, Stamped<EntityRef>>,
    /// (technique, pid) → last alert timestamp. A satisfied co-occurrence pattern
    /// stays satisfied for every later event in the window — without this, one
    /// exec+connect pair re-alerted on every subsequent event of that pid (review
    /// finding: identical alert floods from a single pattern).
    fired: BoundedMap<(&'static str, u32), Stamped<u64>>,
    /// Pids whose `ExecEvent` showed an IGNORED-list name running from an
    /// untrusted location — a rename masquerade (`/tmp/svchost.exe`). The
    /// exclusion is name-keyed and would otherwise be a trivial bypass (user
    /// finding); these pids keep full rule evaluation.
    masquerading: BoundedMap<u32, Option<u64>>,
    /// Pids whose `ExecEvent` showed an image under a system path, started directly
    /// by init (a system service's main process, #652 — nothing here checks package
    /// ownership, see the comment above `agent::sink::SERVICE_MAIN_REFUSAL`'s definition).
    /// Only read by the kill gate ([`Self::is_service_main_process`]); detection and
    /// belief never look at it.
    service_mains: BoundedMap<u32, Option<u64>>,
    /// Pids whose `ExecEvent` showed a login-session image exec'd by its listener
    /// (`sshd-session` under `sshd`, or `sshd` re-exec'd under `sshd` before OpenSSH
    /// 9.8, see `policy::is_login_session`, <https://github.com/synthaea-lab/agent/issues/50>). Same
    /// lifecycle and same single reader (the kill gate) as `service_mains`.
    login_sessions: BoundedMap<u32, Option<u64>>,
    /// Pids whose `ExecEvent` showed a genuine package-manager image at a trusted system
    /// path (`policy::image_is_package_manager`). Read by the kill gate to refuse a kill on a
    /// Bayesian crossing (`KillShield::PackageManager`) and by the finding gate to keep the
    /// dropper-chain/staging rules off a package install. Same provenance-not-evidence rule,
    /// lifecycle and re-exec clearing as `service_mains`: an image that no longer qualifies
    /// drops the pid, so a shell or payload the installer execs into is not shielded.
    package_managers: BoundedMap<u32, Option<u64>>,
    /// Pids whose `ExecEvent` showed a browser image from `policy::is_trusted_browser_image`
    /// at its exact path. Read by the staging and dropper-chain rules to leave the browser's own
    /// scratch files (`policy::is_browser_scratch_file`) out of their payload-write leg, and
    /// nothing else: every other write of the same pid still counts. Provenance, not evidence,
    /// same lifecycle and re-exec clearing as `package_managers`: a launcher script that execs
    /// the browser in place sets it, a browser that execs into something else clears it.
    trusted_browsers: BoundedMap<u32, Option<u64>>,
}

/// Why the kill gate must not terminate a process on a Bayesian crossing alone: what
/// the process *is*, not how much evidence there is. The verdict still
/// escalates; only the kill is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KillShield {
    /// The main process of a system service, started by init (#652).
    ServiceMain,
    /// The process holding an interactive login session (`sshd-session` exec'd by
    /// `sshd`, or `sshd` re-exec'd by `sshd` before OpenSSH 9.8,
    /// `policy::is_login_session`): killing it cuts the operator's session (<https://github.com/synthaea-lab/agent/issues/50>).
    /// Its children are not shielded.
    LoginSession,
    /// A genuine package manager at a trusted system path (`policy::image_is_package_manager`:
    /// `apt`/`dpkg`/`pip`/`npm`, apt's back ends, `winget.exe`/`msiexec.exe`). A package
    /// install is download+spawn+write — the shape of a dropper — so its belief can cross on
    /// benign activity (`winget.exe` reached P=98% on a stock Windows 11 install); killing it
    /// on that crossing would tear down an ordinary install. Provenance, not evidence: a
    /// renamed binary in `/tmp` or a user directory is not one, and a shell or payload the
    /// installer spawns is a different image and stays killable, exactly like a service main's
    /// children. The verdict still escalates; only the kill is refused.
    PackageManager,
}

/// Bounds for a long-lived agent: entities cover the realistic live-pid space with
/// headroom; beliefs are fewer (one per logical entity, not per pid). Evictions are
/// observable via the maps' counters.
const ENTITY_CAP: usize = 65_536;
const BELIEF_CAP: usize = 16_384;
const MAX_PENDING_WEB_SHELLS: usize = 256;
const MAX_RECENT_WEB_REQUESTS: usize = 512;

/// Counts of what the bounded web-shell pairing state dropped since start, for the health
/// surface next to the maps' eviction counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct WebShellShedding {
    /// Shells alerted generically at once because 256 were already pending.
    pub pending_overflow: u64,
    /// Access-log requests dropped from the 512-entry ring before a shell could use them.
    pub requests_evicted: u64,
    /// Pending shells whose late window closed with no access-log line.
    pub late_window_expired: u64,
}

struct PendingWebShell {
    event: ExecEvent,
    request: Option<HttpRequestEvent>,
    initial_deadline_ns: u64,
    late_deadline_ns: u64,
    initial_emitted: bool,
    completion_emitted: bool,
}

impl CorrelationEngine {
    /// Default window: 60 seconds.
    #[must_use]
    pub fn new() -> Self {
        Self::with_window(Duration::from_secs(60))
    }

    #[must_use]
    pub(crate) fn with_window(window: Duration) -> Self {
        Self {
            bus: EventBus::new(window),
            window_ns: window.as_nanos() as u64,
            web_shell_watermark_ns: 0,
            pending_web_shells: VecDeque::with_capacity(MAX_PENDING_WEB_SHELLS),
            recent_web_requests: VecDeque::with_capacity(MAX_RECENT_WEB_REQUESTS),
            web_shell_shedding: WebShellShedding::default(),
            udp_flows: UdpFlowGate::new(),
            beliefs: BoundedMap::new(BELIEF_CAP),
            pid_entities: BoundedMap::new(ENTITY_CAP),
            fired: BoundedMap::new(BELIEF_CAP),
            masquerading: BoundedMap::new(ENTITY_CAP),
            service_mains: BoundedMap::new(ENTITY_CAP),
            login_sessions: BoundedMap::new(ENTITY_CAP),
            package_managers: BoundedMap::new(ENTITY_CAP),
            trusted_browsers: BoundedMap::new(ENTITY_CAP),
        }
    }

    /// Records an event and returns the alerts it triggered, if any.
    /// Processes in the IGNORED list are recorded in the bus (for future
    /// parent/child correlation) but do not evaluate the rules — too much system
    /// noise. Other event variants can still advance a pending web-shell grace period.
    pub fn on_event(&mut self, event: Event) -> Vec<CorrelationAlert> {
        self.advance_web_shell_watermark(event.meta().timestamp_ns);
        if !is_correlated(&event) {
            return self.flush_web_shells();
        }
        if let Event::UdpSend(send) = &event
            && !self.udp_flows.admit(send)
        {
            return self.flush_web_shells();
        }
        // An access-log request has no pid: it only joins a web server's shell by time.
        // Record it, look for that pairing, and skip every pid-keyed step below.
        if let Event::HttpRequest(request) = &event {
            self.record_web_request(request);
            return self.flush_web_shells();
        }
        let web_shell_event = match &event {
            Event::Exec(exec) if crate::rules::is_web_server_shell(exec) => Some(exec.clone()),
            _ => None,
        };
        let pid = event.meta().pid;
        let generation = event.meta().process_generation;
        let comm = event.meta().comm.clone();

        if let Event::Exec(exec) = &event {
            self.record_pid_entity(event.meta());
            self.record_exec_flags(exec, event.meta());
        }
        // The two events that change what an entity's processes add up to.
        let changes_the_entity = matches!(event, Event::Exec(_) | Event::Connect(_));

        self.bus.push(event);

        let entity_key = self.entity_key_for(pid, generation, &comm);
        self.update_belief_for(pid, generation, &entity_key);
        if changes_the_entity {
            self.judge_entity_as_one_process(pid, generation, &entity_key);
        }

        let mut web_alerts =
            web_shell_event.map_or_else(Vec::new, |shell_event| self.queue_web_shell(shell_event));
        // Only inspect bounded pending shell state. We no longer rebuild the full bus event
        // and request vectors for every incoming telemetry event.
        web_alerts.extend(self.flush_web_shells());

        web_alerts.extend(self.evaluate_rules_for(pid, generation, &comm, &entity_key));
        web_alerts
    }

    /// Pushes an access-log request on the bus and into the bounded recent-request window
    /// (counting an eviction when it is full), then looks for a web-shell pairing.
    fn record_web_request(&mut self, request: &HttpRequestEvent) {
        self.bus.push(Event::HttpRequest(request.clone()));
        if self.recent_web_requests.len() == MAX_RECENT_WEB_REQUESTS {
            self.recent_web_requests.pop_front();
            self.web_shell_shedding.requests_evicted += 1;
        }
        self.recent_web_requests.push_back(request.clone());
        self.observe_web_request(request);
    }

    /// Records pid → (ppid, comm) as soon as the `ExecEvent` arrives.
    /// On Windows (ETW), the sensor does not fill in ppid for `ConnectEvent`
    /// (ppid=0 in `EventMeta`) — this table compensates. On Linux (eBPF), ppid
    /// is filled in on all events, so the table is redundant but harmless.
    fn record_pid_entity(&mut self, meta: &EventMeta) {
        if meta.ppid != 0 {
            self.pid_entities.insert(
                meta.pid,
                Stamped {
                    generation: meta.process_generation,
                    value: EntityRef {
                        ppid: meta.ppid,
                        comm: meta.comm.clone(),
                        parent_generation: meta.parent_process_generation,
                    },
                },
            );
        }
    }

    /// Updates the per-pid masquerade, service-main and login-session tables from an exec.
    fn record_exec_flags(&mut self, exec: &ExecEvent, meta: &EventMeta) {
        let (pid, generation, comm) = (meta.pid, meta.process_generation, &meta.comm);
        // Masquerade detection: an IGNORED-list or BAYES_NAME_EXCLUSIONS name is
        // suspicious when EITHER the image path is not in a trusted system
        // location (rename in %TEMP%/tmp) OR the parent is not the expected one
        // (e.g. svchost.exe spawned by cmd.exe instead of services.exe). Either
        // failure alone is enough — both conditions must hold for the exclusion
        // to apply. Shared between both lists: a name only in one of them is
        // simply never looked up by the other's gate below.
        if (is_ignored(comm) || is_bayes_excluded(comm))
            && (!policy::name_exclusion_applies(Some(exec.image_path.as_str()))
                || !policy::parent_exclusion_applies(comm, exec.parent_comm.as_deref()))
        {
            self.masquerading.insert(pid, generation);
        }

        if meta.ppid == 1
            && !exec.image_path.is_empty()
            && policy::service_main_path_is_trusted(exec.image_path.as_str())
        {
            self.service_mains.insert(pid, generation);
        } else {
            // Re-exec clears a stale entry (#755 review, Sollykhan 2026-10-19):
            // `service_mains` was insert-only, so a pid once recorded as a
            // service main (e.g. NetworkManager) kept that status on `self`
            // forever, even after an `Exec` to an image that no longer
            // qualifies — a compromised daemon's `execve("/tmp/x")` stayed
            // immune to the BAYES kill on its new image. Any exec that does
            // not (re-)qualify drops the pid's entry; a no-op when it was
            // never a service main (`BoundedMap::remove` on an absent key).
            self.service_mains.remove(&pid);
        }
        // The parent's image, not `service_mains`: the listener starts at boot,
        // before the agent, so its exec is never seen (the 2026-11-05 e2e run:
        // `parent_image_path` resolved from /proc, no exec for pid 2529). A copy
        // of the real binary exec'd from a user's shell has that shell as parent
        // and qualifies for nothing; the listener's parent is init, so it stays
        // only a service main. Re-exec clears, as for `service_mains`.
        if policy::is_login_session(exec.image_path.as_str(), exec.parent_image_path.as_deref()) {
            self.login_sessions.insert(pid, generation);
        } else {
            self.login_sessions.remove(&pid);
        }
        // A package manager at a trusted path is shielded from a BAYES kill and kept off the
        // dropper-chain finding (`docs/correlation.md`). Image-keyed, widened to a trusted
        // interpreter running its own first-party manager (`node /usr/bin/npm`, `python -m
        // pip`), read from the exec-time argv — `npm`'s `/usr/bin/npm` wrapper re-execs
        // `/usr/bin/node` in place via its shebang, which an image-only check would read as a
        // re-exec into a non-manager and clear. Re-exec clears, as for the shields above: an
        // installer that execs into a shell or payload is a different image with a non-manager
        // argv, so that process stays killable even if this pid once ran a package manager.
        // The image judged is the symlink-resolved one where the sensor has it: a virtualenv's
        // `bin/python` is a symlink under `$HOME`, the kernel's `/proc/<pid>/exe` says it is
        // the system interpreter (#453). A `/tmp/python` that is a real file stays at /tmp.
        if policy::exec_is_package_manager(Some(exec.resolved_image_path()), &exec.argv) {
            self.package_managers.insert(pid, generation);
        } else {
            self.package_managers.remove(&pid);
        }

        // A browser at its captured path (`policy::is_trusted_browser_image`), judged on the
        // resolved image like the package manager above. Re-exec clearing: the launcher script
        // `/usr/bin/chromium-browser` is not one, the binary it execs in place is.
        if policy::is_trusted_browser_image(exec.resolved_image_path()) {
            self.trusted_browsers.insert(pid, generation);
        } else {
            self.trusted_browsers.remove(&pid);
        }
    }

    /// The entity a pid belongs to: the recorded (ppid, comm) when the pid's exec was
    /// seen for the current incarnation, otherwise the fallback (pid, comm).
    /// Keying by (ppid, comm) lets the belief survive respawns: fork+exec = new pid,
    /// same (ppid, comm) → same `BeliefState`.
    fn entity_key_for(&mut self, pid: u32, generation: Option<u64>, comm: &str) -> EntityRef {
        self.pid_entities
            .get(&pid)
            .filter(|entry| entry.current(generation))
            .map(|entry| entry.value.clone())
            .unwrap_or_else(|| EntityRef {
                ppid: pid,
                comm: comm.to_owned(),
                parent_generation: generation,
            })
    }

    /// Updates the belief of `entity_key` with the pid's current `BehaviorVector`.
    fn update_belief_for(&mut self, pid: u32, generation: Option<u64>, entity_key: &EntityRef) {
        if let Some(bv) = self.behavior_vector_for_pid(pid, generation) {
            let now_ns = self.latest_timestamp_ns(pid, generation);
            let state = self.belief_or_insert(entity_key, now_ns);
            // No ML LLR in internal path — external callers use `update_belief_with_ml`.
            update_belief(state, &bv, None, now_ns);
        }
    }

    /// Judges the entity on the events of all its processes together, as if one process
    /// had made them.
    ///
    /// A beacon that respawns as a new process for each connection gives no process a
    /// connection count: each child execs, connects once and exits. Together they are the
    /// same behaviour as one process that reconnects, and are scored the same. The belief
    /// keeps the stronger of this and of what a single process showed, so nothing is
    /// counted twice.
    ///
    /// Only for a pid whose parent the engine knows (an `Exec` with a ppid was seen): the
    /// fallback entity of an unknown process is that process alone. Only on `Exec` and
    /// `Connect`, the events these features are made of, which keeps the second scan of
    /// the window off the file-event path.
    fn judge_entity_as_one_process(
        &mut self,
        pid: u32,
        generation: Option<u64>,
        entity_key: &EntityRef,
    ) {
        let known_parent = self
            .pid_entities
            .peek(&pid)
            .is_some_and(|entry| entry.current(generation));
        if !known_parent {
            return;
        }
        let together: Vec<&Event> = self
            .bus
            .events_for_ppid_comm(
                entity_key.ppid,
                entity_key.parent_generation,
                &entity_key.comm,
            )
            .collect();
        let Some(vector) = BehaviorVector::from_window(&together) else {
            return;
        };
        let now_ns = self.latest_timestamp_ns(pid, generation);
        let state = self.belief_or_insert(entity_key, now_ns);
        update_belief(state, &vector, None, now_ns);
    }

    /// Evaluates the correlation rules and the Bayesian alert for the pid.
    /// IGNORED-list processes evaluate nothing (empty result) unless they are
    /// masquerading.
    fn evaluate_rules_for(
        &mut self,
        pid: u32,
        generation: Option<u64>,
        comm: &str,
        entity_key: &EntityRef,
    ) -> Vec<CorrelationAlert> {
        if is_ignored(comm) && !self.is_masquerading(pid, generation) {
            return Vec::new();
        }
        let now_ns = self.latest_timestamp_ns(pid, generation);
        let mut alerts = self.evaluate(pid, generation, now_ns);
        if !is_bayes_excluded(comm) || self.is_masquerading(pid, generation) {
            alerts.extend(self.bayes_alert(pid, comm, entity_key));
        }
        alerts
    }

    fn latest_timestamp_ns(&self, pid: u32, generation: Option<u64>) -> u64 {
        self.bus
            .events_for_pid(pid, generation)
            .map(|e| e.meta().timestamp_ns)
            .max()
            .unwrap_or(0)
    }
    /// What the bounded web-shell pairing state has dropped since start.
    #[must_use]
    pub fn web_shell_shedding(&self) -> WebShellShedding {
        self.web_shell_shedding
    }

    /// What the UDP flow gate has kept off the bus since start.
    #[must_use]
    pub fn udp_send_shedding(&self) -> UdpSendShedding {
        self.udp_flows.shedding()
    }

    /// Advances observation time without adding a telemetry event. Callers with an idle event
    /// stream can pass [`schema::time::now_ns`] from their timer to expire a web-shell grace
    /// period at its deadline.
    #[must_use]
    pub fn advance_time(&mut self, now_ns: u64) -> Vec<CorrelationAlert> {
        self.advance_web_shell_watermark(now_ns);
        self.flush_web_shells()
    }

    /// Clamp event-clock progress to the local wall clock. Event timestamps ahead of the
    /// host clock remain eligible data, but cannot expire their own grace period.
    fn advance_web_shell_watermark(&mut self, proposed_ns: u64) {
        let bounded_ns = proposed_ns.min(schema::time::now_ns());
        self.web_shell_watermark_ns = self.web_shell_watermark_ns.max(bounded_ns);
    }

    fn queue_web_shell(&mut self, event: ExecEvent) -> Vec<CorrelationAlert> {
        let meta = &event.meta;
        let key = ("web_request_shell", meta.pid);
        if self.pending_web_shells.iter().any(|pending| {
            let pending_meta = &pending.event.meta;
            pending_meta.pid == meta.pid
                && pending_meta.process_generation == meta.process_generation
                && pending_meta.timestamp_ns == meta.timestamp_ns
        }) || self.fired.get(&key).is_some_and(|entry| {
            entry.current(meta.process_generation) && entry.value == meta.timestamp_ns
        }) {
            return Vec::new();
        }

        let request = self
            .recent_web_requests
            .iter()
            .filter(|request| web_request_is_after_shell(meta, request))
            .min_by(|left, right| web_request_key(left).cmp(&web_request_key(right)))
            .cloned();

        let timestamp_ns = meta.timestamp_ns;
        let generation = meta.process_generation;
        if self.pending_web_shells.len() == MAX_PENDING_WEB_SHELLS {
            self.web_shell_shedding.pending_overflow += 1;
            tracing::warn!(
                pid = meta.pid,
                "web-shell pending capacity reached; emitting generic alert immediately"
            );
            self.fired.insert(
                key,
                Stamped {
                    generation,
                    value: timestamp_ns,
                },
            );
            return vec![rule_web_request_shell(&event, None, false)];
        }

        self.pending_web_shells.push_back(PendingWebShell {
            event,
            request,
            initial_deadline_ns: timestamp_ns.saturating_add(WEB_SHELL_GRACE_NS),
            late_deadline_ns: timestamp_ns.saturating_add(WEB_SHELL_LATE_REQUEST_NS),
            initial_emitted: false,
            completion_emitted: false,
        });
        Vec::new()
    }

    fn observe_web_request(&mut self, request: &HttpRequestEvent) {
        for pending in &mut self.pending_web_shells {
            let meta = &pending.event.meta;
            if !web_request_is_after_shell(meta, request) {
                continue;
            }
            let replace = pending.request.as_ref().is_none_or(|current| {
                web_request_key(request)
                    .cmp(&web_request_key(current))
                    .is_lt()
            });
            if replace {
                pending.request = Some(request.clone());
            }
        }
    }

    fn flush_web_shells(&mut self) -> Vec<CorrelationAlert> {
        if self.pending_web_shells.is_empty() {
            return Vec::new();
        }

        let now_ns = self.web_shell_watermark_ns;
        let mut alerts = Vec::new();
        let mut retained = VecDeque::with_capacity(self.pending_web_shells.len());
        while let Some(mut pending) = self.pending_web_shells.pop_front() {
            let meta = &pending.event.meta;
            let shell_key = ("web_request_shell", meta.pid);
            if !pending.initial_emitted && now_ns >= pending.initial_deadline_ns {
                let initial_request = pending
                    .request
                    .as_ref()
                    .filter(|request| request.meta.timestamp_ns <= pending.initial_deadline_ns);
                alerts.push(rule_web_request_shell(
                    &pending.event,
                    initial_request,
                    false,
                ));
                pending.initial_emitted = true;
                pending.completion_emitted = initial_request.is_some();
                self.fired.insert(
                    shell_key,
                    Stamped {
                        generation: meta.process_generation,
                        value: meta.timestamp_ns,
                    },
                );
            }
            if pending.initial_emitted
                && !pending.completion_emitted
                && let Some(request) = pending.request.as_ref()
            {
                alerts.push(rule_web_request_shell(&pending.event, Some(request), true));
                pending.completion_emitted = true;
            }
            if !pending.completion_emitted {
                if now_ns <= pending.late_deadline_ns {
                    retained.push_back(pending);
                } else {
                    // The late window closed with no access-log line: the generic alert
                    // stands alone. Counted, so a site whose lines never arrive is visible.
                    self.web_shell_shedding.late_window_expired += 1;
                }
            }
        }
        self.pending_web_shells = retained;
        alerts
    }

    fn is_masquerading(&self, pid: u32, generation: Option<u64>) -> bool {
        self.masquerading
            .peek(&pid)
            .is_some_and(|&recorded| same_generation(recorded, generation))
    }

    /// Whether `pid` is the main process of a system service: its exec showed an image
    /// under a trusted system path, started directly by init (`ppid == 1`) (#652).
    ///
    /// Provenance, not evidence: the kill gate uses it to refuse to terminate such a
    /// process on a Bayesian crossing alone (`NetworkManager` crossed on a stock host).
    /// A child of that service (a shell spawned by a compromised daemon) is not the
    /// main process and stays killable. An exec with no image path, or never seen, is
    /// not a service main: the sensor not knowing is not a reason to protect.
    ///
    /// A service started before the agent never shows its exec: [`Self::seed_service_main`]
    /// records it from `/proc` at startup instead (#52).
    #[must_use]
    pub fn is_service_main_process(&self, pid: u32, generation: Option<u64>) -> bool {
        self.service_mains
            .peek(&pid)
            .is_some_and(|&recorded| same_generation(recorded, generation))
    }

    /// Records a process that was already running when the agent started as a service main,
    /// under the same test as an `Exec` (`ppid == 1`, an image that passes
    /// `policy::service_main_path_is_trusted`), and returns whether it qualified (#52).
    ///
    /// The correlator only learns service mains from the `ExecEvent`s it sees, so a daemon
    /// started at boot, before the agent, would never be one and the kill gate would treat
    /// it like any other process. `generation` must be the stamp the sensor puts on that
    /// process's events (`primed_generation`), so a recycled pid does not inherit the
    /// status. Any of the three facts unknown means "not a service main": the agent not
    /// knowing is not a reason to protect.
    pub fn seed_service_main(
        &mut self,
        pid: u32,
        ppid: Option<u32>,
        image: Option<&str>,
        generation: Option<u64>,
    ) -> bool {
        let (Some(1), Some(image), Some(generation)) = (ppid, image, generation) else {
            return false;
        };
        if image.is_empty() || !policy::service_main_path_is_trusted(image) {
            return false;
        }
        self.service_mains.insert(pid, Some(generation));
        true
    }

    /// Whether `pid` is a genuine package manager at a trusted system path
    /// (`policy::image_is_package_manager`): its exec image is one, for the incarnation
    /// asked about. Provenance, not evidence — the kill gate refuses to kill it on a
    /// Bayesian crossing (`KillShield::PackageManager`), and the finding gate keeps the
    /// dropper-chain/staging rules off it. A child the installer execs into is a different
    /// image and is not one.
    fn is_package_manager(&self, pid: u32, generation: Option<u64>) -> bool {
        self.package_managers
            .peek(&pid)
            .is_some_and(|&recorded| same_generation(recorded, generation))
    }

    /// Whether `pid` runs a browser image `policy::is_trusted_browser_image` vouches for, for
    /// the incarnation asked about. Gates only the browser's own scratch files out of the
    /// staging and dropper-chain rules' payload-write leg.
    fn is_trusted_browser(&self, pid: u32, generation: Option<u64>) -> bool {
        self.trusted_browsers
            .peek(&pid)
            .is_some_and(|&recorded| same_generation(recorded, generation))
    }

    /// What, if anything, shields `pid` from a kill on a Bayesian crossing alone: a
    /// service main ([`Self::is_service_main_process`]), the process holding a login
    /// session (<https://github.com/synthaea-lab/agent/issues/50>), or a package manager
    /// ([`Self::is_package_manager`]). Same provenance-not-evidence rule for all three: never
    /// seen, or seen with an image that does not qualify, means no shield.
    #[must_use]
    pub fn kill_shield(&self, pid: u32, generation: Option<u64>) -> Option<KillShield> {
        if self.is_service_main_process(pid, generation) {
            return Some(KillShield::ServiceMain);
        }
        if self.is_package_manager(pid, generation) {
            return Some(KillShield::PackageManager);
        }
        self.login_sessions
            .peek(&pid)
            .is_some_and(|&recorded| same_generation(recorded, generation))
            .then_some(KillShield::LoginSession)
    }

    /// Returns a reference to the internal event bus (for ML scoring).
    ///
    /// The ML correlation scorer (`ml::CorrelationScorer`) needs access to the bus to
    /// extract features. This is safe to expose because the bus is already append-only
    /// from the scorer's perspective.
    #[must_use]
    pub fn bus(&self) -> &EventBus {
        &self.bus
    }

    /// Adds an ML LLR to an entity's belief (issue #46 Phase 3) and returns what the belief
    /// is made of afterwards.
    ///
    /// For use by the agent sink after ML scoring, once per score, right after the
    /// [`Self::on_event`] call for the same event. `on_event` already ran the full
    /// decay-then-feature-LLR belief update for this cycle (with no ML term, since
    /// scoring needs the event on the bus first) — this only adds the ML term on
    /// top, via [`crate::bayes::apply_ml_llr`], instead of re-running the whole
    /// update. Calling [`crate::bayes::update_belief`] again here used to double-count
    /// the hand-calibrated feature evidence (PR #345 review: `log_odds` grew ~2x
    /// calibration intent, causing premature `BAYES`/auto-kill on benign processes).
    ///
    /// A pid with no score (gated, out of the training bounds, scorer error, no scorer) has
    /// nothing to add, so the caller does not call this at all: "no score" is not "benign".
    ///
    /// # Parameters
    ///
    /// - `pid`: Process ID to update
    /// - `ml_llr`: the ML log-likelihood ratio, from `ml::score_to_llr`. It is kept only if it
    ///   is stronger than the one the entity remembers, so the returned
    ///   [`BeliefTerms::ml`] can be larger than `ml_llr`.
    ///
    /// # Errors
    ///
    /// Both errors mean the score has no belief to land on, and a caller that scores right
    /// after [`Self::on_event`] for the same pid can ignore them:
    ///
    /// - [`MlUpdateError::UnknownPid`] when the bus holds no event for this incarnation of
    ///   the pid (never seen, or its events have aged out of the window);
    /// - [`MlUpdateError::NoBelief`] when the pid's entity has no belief for this
    ///   incarnation of its parent: another incarnation's child with the same `comm`
    ///   replaced it (#592), or the belief map evicted it at its cap.
    ///
    /// # Example
    ///
    /// ```ignore
    /// // In agent sink after ML scoring, right after `engine.on_event(event)`:
    /// let ml_llr = match scorer.score(engine.bus(), pid, generation) {
    ///     Ok(Some(score)) => Some(ml::score_to_llr(score)),
    ///     Ok(None) => None,  // Gated
    ///     Err(ScorerError::FeatureOutOfBounds { .. }) => None,  // OOD
    ///     Err(e) => { error!("ML scorer: {e}"); None }  // Fail open
    /// };
    /// // Both errors only mean the score had nowhere to land (see # Errors): this event is
    /// // scored without ML, it is not a failure of the event's handling. Log at debug, as
    /// // the agent's sink does, rather than drop the error unseen.
    /// if let Some(llr) = ml_llr {
    ///     match engine.update_belief_with_ml(pid, generation, llr) {
    ///         Ok(terms) => tracing::debug!(pid, log_odds = terms.log_odds, ml_term = terms.ml),
    ///         Err(error) => tracing::debug!(pid, %error, "ML score not folded into the belief"),
    ///     }
    /// }
    /// ```
    pub fn update_belief_with_ml(
        &mut self,
        pid: u32,
        generation: Option<u64>,
        ml_llr: f32,
    ) -> Result<BeliefTerms, MlUpdateError> {
        let entity_key = self
            .entity_of_pid(pid, generation)
            .ok_or(MlUpdateError::UnknownPid { pid })?;

        // `on_event` creates this entity's belief in the same cycle (`BehaviorVector::from_window`
        // is `None` only on an empty window, and the pid's own event is in it), so a miss here
        // means the belief was replaced by another incarnation's child (#592) or evicted at the
        // map's cap.
        let state = self
            .belief_mut(&entity_key)
            .ok_or(MlUpdateError::NoBelief { pid })?;
        apply_ml_llr(state, ml_llr);
        Ok(state.terms())
    }

    /// Like [`Self::update_belief_with_ml`], but also evaluates the Bayesian alert threshold
    /// immediately so a short-lived process pushed past `BAYES_THRESHOLD` on its final event
    /// still emits a `BAYES` alert in the same cycle (respecting ignored/excluded comms and
    /// masquerading checks).
    ///
    /// # Errors
    ///
    /// Same as [`Self::update_belief_with_ml`].
    pub fn update_belief_with_ml_and_alert(
        &mut self,
        pid: u32,
        generation: Option<u64>,
        ml_llr: f32,
    ) -> Result<(BeliefTerms, Option<CorrelationAlert>), MlUpdateError> {
        let entity_key = self
            .entity_of_pid(pid, generation)
            .ok_or(MlUpdateError::UnknownPid { pid })?;

        let terms = {
            let state = self
                .belief_mut(&entity_key)
                .ok_or(MlUpdateError::NoBelief { pid })?;
            apply_ml_llr(state, ml_llr);
            state.terms()
        };

        let alert = if (is_ignored(&entity_key.comm) || is_bayes_excluded(&entity_key.comm))
            && !self.is_masquerading(pid, generation)
        {
            None
        } else {
            self.bayes_alert(pid, &entity_key.comm, &entity_key)
        };

        Ok((terms, alert))
    }

    /// Adds the "this process's image is not in the fleet's common set" evidence to its
    /// entity's belief (issue #76). Weak and capped: it adds
    /// [`crate::bayes::RARITY_LLR`] within an allowance of
    /// [`crate::bayes::RARITY_MAX_TOTAL_LLR`] that decays with the belief, so on its own it can
    /// never approach the alert threshold. It does not raise an alert itself: the belief is
    /// judged at the entity's next event, like the ML term of [`Self::update_belief_with_ml`].
    ///
    /// The caller decides whether there is evidence at all (a snapshot exists, covers enough
    /// hosts, and the event carries a hash); this only applies it. Called from the agent's
    /// enrichment worker, which learns the hash after the exec was correlated.
    ///
    /// Returns whether it was applied: `false` when the correlator has no belief for this
    /// incarnation of the pid (never seen, evicted, or a different incarnation), a normal
    /// condition the caller counts and otherwise ignores.
    pub fn apply_rarity_evidence(&mut self, pid: u32, generation: Option<u64>) -> bool {
        let Some(entity_key) = self.entity_of_pid(pid, generation) else {
            return false;
        };
        let Some(state) = self.belief_mut(&entity_key) else {
            return false;
        };
        apply_rarity_llr(state);
        true
    }

    /// The entity `(ppid, comm)` a pid's belief is kept under: the one recorded when the pid
    /// was last correlated, else rebuilt from the bus. `None` when the bus holds no event
    /// for this incarnation of the pid.
    fn entity_of_pid(&mut self, pid: u32, generation: Option<u64>) -> Option<EntityRef> {
        let comm = self
            .bus
            .events_for_pid(pid, generation)
            .last()
            .map(|e| e.meta().comm.clone())?;
        Some(self.entity_key_for(pid, generation, &comm))
    }

    /// The belief for `entity`, created if absent. A stored belief built for a
    /// *different* incarnation of the parent (two known, different stamps) belongs to
    /// another entity that happens to share `(ppid, comm)`: it is replaced, not
    /// inherited (#592). A stamp is adopted when the stored belief had none, so a later
    /// different one is recognised.
    fn belief_or_insert(&mut self, entity: &EntityRef, now_ns: u64) -> &mut BeliefState {
        let id = entity.id();
        let stale = self
            .beliefs
            .peek(&id)
            .is_some_and(|b| !same_generation(b.generation, entity.parent_generation));
        if stale {
            self.beliefs.remove(&id);
        }
        let entry = self.beliefs.get_or_insert_with(id, || Stamped {
            generation: entity.parent_generation,
            value: BeliefState::new(now_ns),
        });
        if entry.generation.is_none() {
            entry.generation = entity.parent_generation;
        }
        &mut entry.value
    }

    /// The belief for `entity` if one exists for this incarnation of the parent.
    fn belief_mut(&mut self, entity: &EntityRef) -> Option<&mut BeliefState> {
        let entry = self.beliefs.get_mut(&entity.id())?;
        entry
            .current(entity.parent_generation)
            .then_some(&mut entry.value)
    }

    /// Bayesian alert — only once per threshold crossing.
    /// Reset when `log_odds` drops back below `BAYES_THRESHOLD` (decay).
    fn bayes_alert(
        &mut self,
        pid: u32,
        comm: &str,
        entity_key: &EntityRef,
    ) -> Option<CorrelationAlert> {
        let state = self.belief_mut(entity_key)?;
        if state.log_odds > BAYES_THRESHOLD && !state.alerted {
            state.alerted = true;
            Some(CorrelationAlert {
                technique: "BAYES",
                severity: Severity::Critical,
                trigger_event: None,
                // The terms after the total say how much of the verdict is the model's
                // (`ml=`), next to the hand-calibrated behaviour evidence and rarity.
                message: format!(
                    "pid={pid} comm={comm}: high Bayesian score \
                     (log_odds={:.2}, P={:.0}%, {})",
                    state.log_odds,
                    state.probability() * 100.0,
                    state.terms()
                ),
            })
        } else {
            if state.log_odds <= BAYES_THRESHOLD && state.alerted {
                // Decay brought the belief back below the threshold — reset the flag.
                state.alerted = false;
            }
            None
        }
    }

    /// Returns the Bayesian belief state for a given PID.
    /// Uses the (ppid, comm) key if the PID has been seen in an `ExecEvent`,
    /// otherwise rebuilds the fallback key (pid, comm) from the bus — consistent
    /// with the fallback used in `on_event`.
    /// Test scaffolding only today (`src/tests/behavior.rs`) — promote back to
    /// `pub` when a real consumer appears.
    /// A read-only view of the belief kept for `pid`'s entity, `None` when there is none.
    #[must_use]
    pub fn belief_for_pid(&self, pid: u32) -> Option<&BeliefState> {
        let event = self.bus.events_for_pid(pid, None).last()?;
        let generation = event.meta().process_generation;
        if let Some(entry) = self.pid_entities.peek(&pid)
            && entry.current(generation)
        {
            return self.beliefs.peek(&entry.value.id()).map(|b| &b.value);
        }
        // Fallback: recover the comm from the bus to rebuild the same key
        // as the one inserted in on_event — (pid, comm.clone()).
        let comm = event.meta().comm.clone();
        self.beliefs.peek(&(pid, comm)).map(|b| &b.value)
    }

    #[cfg(test)]
    pub(crate) fn belief_for_entity(&self, parent: u32, comm: &str) -> Option<&BeliefState> {
        self.beliefs
            .peek(&(parent, comm.to_string()))
            .map(|b| &b.value)
    }

    /// Evaluates all the co-occurrence rules for a given pid, emitting each
    /// satisfied pattern once per correlation window rather than on every event.
    fn evaluate(
        &mut self,
        pid: u32,
        generation: Option<u64>,
        now_ns: u64,
    ) -> Vec<CorrelationAlert> {
        let mut alerts = Vec::new();
        let window_ns = self.window_ns;

        // Keyed by rule identity, not technique: distinct rules may share a technique
        // string (a subset and its superset, e.g. exec_smb and assembly_smb) yet are
        // separate findings that must each dedupe on their own.
        let mut push_once = |fired: &mut BoundedMap<(&'static str, u32), Stamped<u64>>,
                             rule_id: &'static str,
                             alert: CorrelationAlert| {
            let key = (rule_id, pid);
            let recently = fired.get(&key).is_some_and(|entry| {
                entry.current(generation) && now_ns.saturating_sub(entry.value) <= window_ns
            });
            if !recently {
                fired.insert(
                    key,
                    Stamped {
                        generation,
                        value: now_ns,
                    },
                );
                alerts.push(alert);
            }
        };

        // The bare spawn+connect and respawn+connect co-occurrences are demoted to belief
        // evidence only (roadmap §3, `docs/correlation.md`): they surface no alert here, so
        // the exec leg survives only in the combination rules below, which a payload file
        // write (a bare beacon never does one) separates from benign updater traffic. The
        // belief still receives the spawn+connect signal through `BehaviorVector`
        // (`update_belief_for` / `judge_entity_as_one_process`).
        //
        // A package manager is download+spawn+write by nature, so both combination rules fire
        // on every install (winget, apt's back ends; `docs/correlation.md`). Gate them on the
        // same trusted-path image provenance as the kill shield: suppressed on a package
        // manager, still firing for a shell or unknown image (a real dropper, and a payload
        // the installer execs into). A noise gate on a surfaced finding, not the kill
        // decision — that is the shield, enforced separately in the sink.
        //
        // A browser's own scratch files in /tmp (`policy::is_browser_scratch_file`) are not a
        // payload: with a DNS lookup in the same window they made a headless Chromium start
        // read as a dropper in 4 runs of 15 (Rocky 9.7, 2026-12-04). Only that file name, only
        // for a pid running the captured browser image; any other write by the same pid, and
        // the same name written by any other image, still counts.
        let browser = self.is_trusted_browser(pid, generation);
        if !self.is_package_manager(pid, generation) {
            if let Some(alert) = rule_spawn_connect_filewrite(pid, generation, &self.bus, browser) {
                push_once(&mut self.fired, "spawn_connect_filewrite", alert);
            }

            if let Some(alert) = rule_connect_filewrite(pid, generation, &self.bus, browser) {
                push_once(&mut self.fired, "connect_filewrite", alert);
            }

            if let Some(alert) = rule_external_connect_persistence(pid, generation, &self.bus) {
                push_once(&mut self.fired, "external_connect_persistence", alert);
            }

            if let Some(alert) = rule_temp_exec_external_egress(pid, generation, &self.bus) {
                push_once(&mut self.fired, "temp_exec_external_egress", alert);
            }
        }

        if let Some(alert) = rule_dns_exfil(pid, generation, &self.bus) {
            push_once(&mut self.fired, "dns_exfil", alert);
        }

        if let Some(alert) = rule_credential_read_external_egress(pid, generation, &self.bus) {
            push_once(&mut self.fired, "credential_read_external_egress", alert);
        }

        // New-telemetry rules — AssemblyLoad + SmbConnect.
        // `rule_assembly_smb` is the superset; check it first and skip the two
        // subset rules (exec_smb, assembly_connect) if the full chain fires,
        // matching the pattern of rule_spawn_connect_filewrite above.
        if let Some(alert) = rule_assembly_smb(pid, generation, &self.bus) {
            push_once(&mut self.fired, "assembly_smb", alert);
        } else {
            if let Some(alert) = rule_assembly_connect(pid, generation, &self.bus) {
                push_once(&mut self.fired, "assembly_connect", alert);
            }
            if let Some(alert) = rule_exec_smb(pid, generation, &self.bus) {
                push_once(&mut self.fired, "exec_smb", alert);
            }
        }

        alerts
    }

    /// Computes the behavioral vector for a given PID from the events
    /// currently in the sliding window.
    ///
    /// Returns `None` if the PID has no events in the window.
    #[must_use]
    pub(crate) fn behavior_vector_for_pid(
        &self,
        pid: u32,
        generation: Option<u64>,
    ) -> Option<BehaviorVector> {
        let events: Vec<&Event> = self.bus.events_for_pid(pid, generation).collect();
        BehaviorVector::from_window(&events)
    }
}

impl Default for CorrelationEngine {
    fn default() -> Self {
        Self::new()
    }
}
