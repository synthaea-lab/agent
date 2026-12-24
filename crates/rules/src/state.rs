//! Correlation rules: [`RuleState`] keeps a sliding history (pid→comm, recent writes,
//! per-window counters) and consults it on every event. Each rule stays a dedicated
//! method, with its calibration constants next to it.

use std::{collections::HashMap, net::IpAddr};

use schema::{
    AuthEvent, BitsJobEvent, ConnectEvent, DnsQueryEvent, Event, ExecEvent, FileDeleteEvent,
    FileOpenEvent, FileQuarantineEvent, FileRenameEvent, FileWriteEvent, ListenPortEvent,
    MemfdCreateEvent, NetworkFlowEvent, PolicyDenialEvent, SessionEvent, UnitStopEvent, User,
    detection::Severity,
};
use store::BoundedMap;

use crate::{
    Alert,
    auth_state::AuthState,
    credfiles::CredentialReads,
    download_state::DownloadState,
    drift_state::DriftState,
    exclusions::{
        AGENT_CHILD_EXCLUSIONS, LOLBIN_LEGIT_PARENTS, LOLBINS, SELF_SPAWN_BROWSER_IMAGES,
        SELF_SPAWN_EXCLUSIONS, SELF_SPAWN_PARENT_EXCLUSIONS, SELF_SPAWN_SCRIPT_HOSTS,
        SELF_SPAWN_THRESHOLD, SELF_SPAWN_TRUSTED_THRESHOLD, SELF_SPAWN_WINDOW_NS,
        SERVICE_COMM_PREFIXES, SERVICE_COMMS, SHELL_COMMS, SUSPECT_CHILDREN_WIN,
        SUSPECT_PARENTS_WIN,
    },
    impact_state::ImpactState,
    input_capture::InputDeviceReads,
    lsass::{self, LSASS_ACCESS_ALERT_WINDOW_NS, LSASS_THREAD_ALERT_WINDOW_NS},
    memfd_state::MemfdState,
    network_state::NetworkState,
    powershell_profile,
    privesc::IdentityRequests,
    proc_mem_state::ProcMemState,
    ptrace_state::PtraceState,
    registry_autostart::{self, AUTOSTART_ALERT_WINDOW_NS},
    remote_thread::{self, REMOTE_THREAD_ALERT_WINDOW_NS},
    signature_gate::SignatureGatedAlert,
    sliding::{SlidingCounter, SlidingDistinct},
    staging::StagingState,
    startup_folder,
    task_registration::TaskRegistrations,
    taskbar_shortcut,
};

/// False only when both generation stamps exist and differ: the same rule as
/// [`PidFact::current`], a pid reused by another process must not inherit a fact.
pub(crate) fn same_incarnation(recorded: Option<u64>, wanted: Option<u64>) -> bool {
    !matches!((recorded, wanted), (Some(a), Some(b)) if a != b)
}

/// What the rules remember about a pid, and for which incarnation of it.
///
/// The kernel recycles pids, and the schema has no exit event, so a cache keyed on
/// the pid alone hands a new process the name or image path of the one that held the
/// number before it (#519). `generation` is the sensor's stamp for the incarnation
/// the fact was recorded for ([`schema::EventMeta::process_generation`]); a lookup
/// that names a different one misses. `None` on either side means "cannot tell" and
/// reads as a match: an entry seeded at startup, or an event from a platform with no
/// stamp (macOS), behaves exactly as before.
#[derive(Debug, Clone)]
pub(crate) struct PidFact {
    generation: Option<u64>,
    pub(crate) value: String,
}

impl PidFact {
    fn new(generation: Option<u64>, value: String) -> Self {
        Self { generation, value }
    }

    /// A fact from an external table at startup (Windows): no stamp to compare.
    pub(crate) fn seeded(value: String) -> Self {
        Self::new(None, value)
    }

    /// The value cached for `pid`, unless it was recorded for another incarnation
    /// than `generation`.
    pub(crate) fn current(
        map: &BoundedMap<u32, Self>,
        pid: u32,
        generation: Option<u64>,
    ) -> Option<&str> {
        let fact = map.peek(&pid)?;
        match (fact.generation, generation) {
            (Some(recorded), Some(wanted)) if recorded != wanted => None,
            _ => Some(fact.value.as_str()),
        }
    }
}

/// Sliding history needed by the correlation rules:
/// - T1105 (Ingress Tool Transfer): a path recently written by `curl`/`wget` is
///   executed shortly after. Correlated by path + time window rather than by a strict
///   parent/child process link — more robust to the various invocation forms
///   (`curl -o x && x`, `sh -c 'wget -O x; x'`, where `x` is not necessarily a direct
///   child of `curl`/`wget`).
/// - T1059 (suspicious process lineage): a shell interpreter executed directly by a
///   web server process — classic indicator of a web shell / RCE.
pub struct RuleState {
    /// pid → comm of the last exec seen for this pid, to recover the parent's comm
    /// (T1059) with a simple `ppid` lookup without having to walk the process tree in
    /// userspace. LRU-bounded (`store::BoundedMap`) — a long-lived agent must not
    /// grow this without limit. `pub(crate)` for the `seed_processes` test.
    pub(crate) pid_comm: BoundedMap<u32, PidFact>,
    /// pid → kernel-reported `image_path` of the last exec seen for this pid. The
    /// only race-free source of "which binary is this pid" for rename-time
    /// exclusions: `FileRenameEvent::executable_path` is read from `/proc/<pid>/exe`
    /// after the event crossed the ring buffer, so a short-lived process (real
    /// `sed -i.bak`, or an encryptor that exits right after its renames) is already
    /// gone and it reads `None` (#513 review). LRU-bounded like `pid_comm`. `pub(crate)` for the
    /// `seed_processes` test.
    pub(crate) pid_image_path: BoundedMap<u32, PidFact>,
    /// pid → the exec generation at which this pid's exec-time image and argv were a
    /// genuine package manager (`policy::exec_is_package_manager`), so the scan rules can
    /// tell an `apt`/`npm`/`pip` fan-out apart from a scanner (#465). Recorded at exec
    /// from the image at a trusted path — widened to a trusted interpreter running its own
    /// first-party manager (`node /usr/bin/npm`, `python -m pip`) via the exec-time argv —
    /// never from `comm`. A re-exec into a non-manager clears it, so a shell or payload the
    /// installer spawns is a different image with a non-manager argv and is not shielded.
    /// The same provenance-not-evidence fact the correlator's `KillShield::PackageManager`
    /// keeps, recomputed here because a detection engine must not depend on the correlator.
    /// LRU-bounded like `pid_image_path`.
    package_managers: BoundedMap<u32, Option<u64>>,
    /// pid → the exec generation at which this pid's image was a genuine package manager given
    /// a command to run on its command line (`policy::argv_names_package_manager_hook`: a dpkg
    /// `--post-invoke`, an rpm `--eval`). What it runs is the caller's, so
    /// [`Self::persistence_write_from_package_install`] does not exempt its tree.
    hooked_package_managers: BoundedMap<u32, Option<u64>>,
    /// pid → generation of the processes of an initramfs build (Debian's, dracut): the builder's own exec,
    /// each exec whose exec-time parent image is the builder ([`crate::stateless::is_initramfs_builder`]), that parent
    /// itself (the script, or the forked subshell it runs `cp` from, which never execs), and every
    /// exec under one of them (`find … -exec cp`). Their `cp -p` copies are not a timestomp. A
    /// re-exec outside the build clears the pid. LRU-bounded like `pid_image_path`.
    initramfs_tree: BoundedMap<u32, Option<u64>>,
    /// Linux T1070.006 requests waiting for their writer's exec: see [`crate::settime`].
    set_times: crate::settime::SetTimeQueue,
    /// Shadow-file reads waiting for their reader's exec: see
    /// [`crate::credfiles::shadow_read_waits_for_exec`].
    shadow_reads: crate::settime::ExecWaitQueue<FileOpenEvent>,
    /// SETUID-ROOT-REQUEST's queued requests, stream clock and exec history: see
    /// [`IdentityRequests`].
    identity: IdentityRequests,
    /// T1105, T1204.002, T1197 and T1553.005, the download-to-execution joins: see
    /// [`DownloadState`].
    downloads: DownloadState,
    /// (ppid, comm) → sliding counter for SELF-SPAWN (T1059 Windows). LRU-bounded.
    self_spawn: BoundedMap<(u32, String), SlidingCounter>,
    /// RANSOMWARE-RENAME, write-new-then-unlink, write-volume T1486, the timestomp dedup and
    /// the damage manifest: see [`ImpactState`].
    impact: ImpactState,
    /// BEACON, SCAN-SPREAD/-VERTICAL, EGRESS-VOLUME/-DOMAIN and ARCHIVE-EXFIL: see
    /// [`NetworkState`].
    network: NetworkState,
    /// Lineage → the discovery commands it ran inside the window, for RECON-BURST
    /// (T1057/T1082/T1016/T1087, #378). LRU-bounded.
    recon_burst: BoundedMap<crate::recon::Lineage, crate::recon::ReconWindow>,
    /// pid → the lineage its children belong to, for each one-shot shell wrapper
    /// (`sh -c`, `cmd /c`) seen running. LRU-bounded.
    recon_wrappers: BoundedMap<u32, crate::recon::Wrapper>,
    /// STAGING-DIR (T1074.001, #380): see [`StagingState`].
    staging: StagingState,
    /// pid → the lineage it was exec'd under, for the rules that see a process later
    /// (SSH-FANOUT reads it on the process's connects). LRU-bounded.
    exec_lineage: BoundedMap<u32, crate::recon::ExecLineage>,
    /// Lineage → distinct SSH destinations, for SSH-FANOUT (T1021.004, #378). LRU-bounded.
    ssh_fanout: BoundedMap<crate::recon::Lineage, SlidingDistinct<IpAddr>>,
    /// Lineage → distinct security-software discovery commands, for SECURITY-DISCOVERY
    /// (T1518.001, #378). LRU-bounded.
    security_discovery: BoundedMap<crate::recon::Lineage, SlidingDistinct<&'static str>>,
    /// Lineage → distinct services it stopped, for SERVICE-STOP-BURST (T1489, #381).
    /// LRU-bounded.
    service_stop: BoundedMap<crate::recon::Lineage, SlidingDistinct<String>>,
    /// Security-unit stops waiting to be judged, and what execs did to those units, for
    /// UNEXPLAINED-UNIT-STOP (T1562.001, #1085): see [`crate::unitstop`].
    unit_stops: crate::unitstop::UnitStops,
    /// Control drop-ins the manager wrote for listed units, waiting to be judged, and the
    /// `systemctl set-property` execs that explain them, for SET-PROPERTY-DROPIN (T1562.001,
    /// agent#533): see [`crate::securitytool::ControlDropins`].
    control_dropins: crate::securitytool::ControlDropins,
    /// Recent persistence-rename alerts keyed by `(pid, generation, old_path, new_path)` →
    /// `timestamp_ns`, deduplicated over a 1-second window. GNU coreutils `mv` probes
    /// `renameat2(RENAME_NOREPLACE)` first and, when the target already exists (e.g.
    /// `/usr/sbin` symlinked to `/usr/bin` on Fedora 43), retries `renameat2(0)` ~20 µs
    /// later; since the eBPF hook fires on `sys_enter_renameat2`, both emit identical
    /// `FileRenameEvent`s for one rename.
    recent_persistence_renames: BoundedMap<(u32, Option<u64>, String, String), u64>,
    /// Lineage → its last SERVICE-STOP-BURST finding, so a T1486 finding from the same lineage
    /// can say it was preceded by one (#973). Read for the message only. LRU-bounded.
    burst_marks: BoundedMap<crate::recon::Lineage, crate::impactctx::BurstMark>,
    /// Lineage → its last T1486 or T1490 finding, so a shutdown from the same lineage can be
    /// reported as context for it (T1529, #973). LRU-bounded.
    impact_marks: BoundedMap<crate::recon::Lineage, crate::impactctx::ImpactMark>,
    /// LISTENER-DRIFT and POLICY-DENIAL-DRIFT: see [`DriftState`].
    drift: DriftState,
    /// FIRST-SEEN-LOGON, ODD-HOUR-LOGON, the T1110 failure burst and the RDP, `sudo`/`su` and
    /// session-reconnect joins: see [`AuthState`].
    auth: AuthState,
    /// CREDENTIAL-READ (T1003.008, T1552, T1555, #377): see [`CredentialReads`].
    credential_reads: CredentialReads,
    /// T1056.001, a read of a keyboard's evdev node outside the input stack: see
    /// [`InputDeviceReads`].
    input_device_reads: InputDeviceReads,
    /// (caller pid, process generation, granted) → the last alert, for LSASS-ACCESS
    /// (T1003.001, <https://github.com/synthaea-lab/agent/issues/45>): one alert per outcome per window, whatever masks the caller tries;
    /// the generation keeps a new process on a recycled pid from inheriting the window.
    /// LRU-bounded like every other counter.
    lsass_access: BoundedMap<(u32, Option<u64>, bool), SlidingCounter>,
    /// (creator pid, process generation) → the last alert, for LSASS-REMOTE-THREAD (T1055,
    /// <https://github.com/synthaea-lab/agent/issues/45>): one alert per injector per window. LRU-bounded like every other counter.
    lsass_threads: BoundedMap<(u32, Option<u64>), SlidingCounter>,
    /// (creator pid, process generation, owner pid) → the last alert, for REMOTE-THREAD (T1055):
    /// one alert per creator and owner per window. LRU-bounded like every other counter.
    remote_threads: BoundedMap<(u32, Option<u64>, u32), SlidingCounter>,
    /// (writer pid, process generation, key and value or file) → the last alert, for the
    /// registry autostart rules (RUN-KEY, WINLOGON-HELPER, IFEO-DEBUGGER, COM-HIJACK) and
    /// STARTUP-FOLDER: one alert per value or file a writer sets per window. LRU-bounded like
    /// every other counter.
    autostart_writes: BoundedMap<(u32, Option<u64>, String), SlidingCounter>,
    /// Distinct LDAP searches per process for the enumeration-sweep rule
    /// (T1087.002, #364).
    ldap_burst: crate::ldap::LdapBurst,
    /// T1053.005 creation, deduplicated across its two channels: see [`TaskRegistrations`].
    task_registrations: TaskRegistrations,
    /// The agent's own pid, for [`Self::check_self_spawn`]'s narrow exclusion of
    /// its own known children (issue #403). `None` until [`Self::seed_own_pid`] is
    /// called — `sensor-*` crates stay `schema`-only (`tools/check-deps.py`), so
    /// this cannot be discovered from inside a sensor and must be seeded by the
    /// agent binary, same caller responsibility as `seed_pid_comm`.
    own_pid: Option<u32>,
    /// Library directories the host's `ld.so.conf` declares, as `/`-terminated trust
    /// prefixes, on top of the built-in baseline (T1574.006, #363). Empty until
    /// [`Self::seed_ld_trust_from_system`] runs — the rule then falls back to the
    /// baseline alone, which only costs false positives on vendor directories.
    ld_trust_extra: Vec<String>,
    /// T1620, the memfd-exec correlation: see [`MemfdState`].
    memfd: MemfdState,
    /// T1055.008, writes into a process after attaching to it: see [`PtraceState`].
    ptrace: PtraceState,
    /// T1055.009 and T1003.007, writes into and reads of a process through its `/proc/<pid>/mem`:
    /// see [`ProcMemState`].
    proc_mem: ProcMemState,
}
/// The deepest package-manager ancestry the base64-decode suppression walks
/// ([`RuleState::lineage_rooted_in_package_manager`]): apt's longest benign shape is
/// `apt-get → dpkg → <maintainer-script shell> → base64`, three hops, so this leaves
/// generous headroom while keeping the walk bounded — a recycled-pid link cannot loop it.
pub(crate) const PACKAGE_MANAGER_ANCESTRY_DEPTH: usize = 16;
/// Same bound as the correlator's entity table: the realistic live-pid space.
pub(crate) const PID_COMM_CAP: usize = 65_536;
/// Counter/write-history bounds — one logical entity per key, far fewer than pids.
pub(crate) const COUNTER_CAP: usize = 16_384;
/// Deduplication window for identical `(pid, generation, old_path, new_path)` persistence renames
/// (handles GNU `mv`'s `renameat2(RENAME_NOREPLACE)` probe followed ~20 µs later by `renameat2(0)`).
const PERSISTENCE_RENAME_DEDUP_NS: u64 = 1_000_000_000;

impl Default for RuleState {
    fn default() -> Self {
        Self::new()
    }
}

impl RuleState {
    /// Creates empty per-rule state. Every map is a `BoundedMap` with a fixed cap, so state
    /// stays bounded under hostile event streams.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pid_comm: BoundedMap::new(PID_COMM_CAP),
            pid_image_path: BoundedMap::new(PID_COMM_CAP),
            package_managers: BoundedMap::new(PID_COMM_CAP),
            hooked_package_managers: BoundedMap::new(PID_COMM_CAP),
            initramfs_tree: BoundedMap::new(PID_COMM_CAP),
            set_times: crate::settime::SetTimeQueue::default(),
            shadow_reads: crate::settime::ExecWaitQueue::default(),
            identity: IdentityRequests::new(),
            downloads: DownloadState::new(),
            self_spawn: BoundedMap::new(COUNTER_CAP),
            impact: ImpactState::new(),
            ldap_burst: crate::ldap::LdapBurst::new(),
            network: NetworkState::new(),
            staging: StagingState::new(),
            recon_burst: BoundedMap::new(COUNTER_CAP),
            recon_wrappers: BoundedMap::new(COUNTER_CAP),
            exec_lineage: BoundedMap::new(PID_COMM_CAP),
            ssh_fanout: BoundedMap::new(COUNTER_CAP),
            security_discovery: BoundedMap::new(COUNTER_CAP),
            service_stop: BoundedMap::new(COUNTER_CAP),
            unit_stops: crate::unitstop::UnitStops::new(),
            control_dropins: crate::securitytool::ControlDropins::new(),
            recent_persistence_renames: BoundedMap::new(COUNTER_CAP),
            burst_marks: BoundedMap::new(COUNTER_CAP),
            impact_marks: BoundedMap::new(COUNTER_CAP),
            drift: DriftState::new(),
            auth: AuthState::new(),
            credential_reads: CredentialReads::new(),
            input_device_reads: InputDeviceReads::new(),
            lsass_access: BoundedMap::new(COUNTER_CAP),
            lsass_threads: BoundedMap::new(COUNTER_CAP),
            remote_threads: BoundedMap::new(COUNTER_CAP),
            autostart_writes: BoundedMap::new(COUNTER_CAP),
            task_registrations: TaskRegistrations::new(),
            own_pid: None,
            ld_trust_extra: Vec::new(),
            memfd: MemfdState::new(),
            ptrace: PtraceState::new(),
            proc_mem: ProcMemState::new(),
        }
    }

    /// Seeds the agent's own pid (issue #403), so [`Self::check_self_spawn`] can
    /// narrowly exclude its own known children (`AGENT_CHILD_EXCLUSIONS`) instead
    /// of alerting on the Event Log sensor's `wevtutil`/`auditpol` poll loop. Not a
    /// blanket "ignore every child of this pid": the exclusion still requires the
    /// child's image to live at a trusted system path, since `ppid` alone is
    /// spoofable. Call once at startup, same as `seed_pid_comm`/`seed_listen_ports`.
    pub fn seed_own_pid(&mut self, pid: u32) {
        self.own_pid = Some(pid);
    }

    /// Loads the host's dynamic-linker trust set from `/etc/ld.so.conf` (`include`s
    /// followed) for the `LD_PRELOAD`/`LD_AUDIT` hijack rule (T1574.006, #363), so a vendor
    /// library directory registered with `ldconfig` (`/opt/<app>/lib`) is not mistaken
    /// for a planted preload. Linux-only in practice: elsewhere the file does not
    /// exist and this is a no-op. Best-effort, same caller responsibility as
    /// [`Self::seed_processes`]: call once at startup; an unreadable file only means the
    /// rule judges against the built-in baseline.
    pub fn seed_ld_trust_from_system(&mut self) {
        self.seed_ld_trust_dirs(crate::ld_trust::collect_ld_dirs(
            std::path::Path::new(crate::ld_trust::LD_SO_CONF),
            &crate::ld_trust::read_file,
            &crate::ld_trust::list_dir,
        ));
    }

    /// Replaces the extra trusted directories (already normalized, `/`-terminated).
    /// The seam [`Self::seed_ld_trust_from_system`] goes through; exposed for callers
    /// and tests that supply their own list.
    pub fn seed_ld_trust_dirs(&mut self, dirs: Vec<String>) {
        self.ld_trust_extra = dirs;
    }

    /// Pre-fills the LISTENER-DRIFT baseline from the agent's own startup
    /// snapshot — without this, every service already listening when the agent
    /// attaches (sshd, nginx started by systemd at boot) would look exactly like
    /// a freshly planted backdoor listener on the very first poll after startup.
    /// Same principle, same caller responsibility, as [`Self::seed_processes`].
    pub fn seed_listen_ports(&mut self, ports: impl IntoIterator<Item = (IpAddr, u16, u8)>) {
        self.drift.seed_listen_ports(ports);
    }

    /// Pre-fills `pid_comm` from an external table (pid → comm) — the Windows
    /// equivalent of `seed_processes` for systems without /proc. To be called once at
    /// startup with the list of already-running processes, so that the parent-side
    /// exclusions (SELF-SPAWN, T1059) also apply to processes started before the agent
    /// (e.g. RuntimeBroker.exe).
    pub fn seed_pid_comm(&mut self, map: HashMap<u32, String>) {
        self.pid_comm.extend(
            map.into_iter()
                .map(|(pid, comm)| (pid, PidFact::seeded(comm))),
        );
    }

    /// Pre-fills `pid_comm`, and `pid_image_path` where an image is given, with the processes
    /// already running at startup: `(pid, comm, image, generation)`, read by the caller (the
    /// agent binary, from `/proc`, with the sensor's own derivation of the stamp). Without this,
    /// only processes exec'd *after* the collector attaches are known — T1059 can then never
    /// resolve the comm of a web server started before the agent (the normal case:
    /// nginx/apache launched by systemd at boot, agent launched afterwards), blinding the rule
    /// to any service already in place. Found in real conditions on 2026-08-14: an nginx
    /// webshell (perl module, `system("/bin/sh", ...)`) triggered no T1059 alert as long as
    /// nginx had started before the agent — yet the most common case in practice.
    ///
    /// `generation` is the stamp the sensor puts on that process's events ([`PidFact`]): a
    /// seeded fact answers only for that incarnation, so a pid that died and was reused by
    /// another process does not inherit the seeded comm or image. `None` (no stamp readable)
    /// reads as "cannot tell" and matches. The image goes to the other readers of
    /// `pid_image_path` too (#17).
    pub fn seed_processes(
        &mut self,
        processes: impl IntoIterator<Item = (u32, String, Option<String>, Option<u64>)>,
    ) {
        for (pid, comm, image, generation) in processes {
            self.pid_comm.insert(pid, PidFact::new(generation, comm));
            if let Some(image) = image {
                self.pid_image_path
                    .insert(pid, PidFact::new(generation, image));
            }
        }
    }

    /// Resolves a pid's comm: `pid_comm` first (filled by the execs seen since startup,
    /// plus `seed_processes`), then falls back to a live `/proc` read.
    ///
    /// The fallback is necessary: `pid_comm` only knows a process if it exec'd during
    /// the capture, or was already running at startup (`seed_processes`) — not
    /// processes `fork()`'d *after* startup that never exec afterwards (e.g. an nginx
    /// worker respawned by the master). Found in real conditions on 2026-08-14 with an
    /// unstable nginx perl module that kept churning workers: `seed_processes` alone
    /// let through any worker created after the collector attached. The fallback reads
    /// `/proc/{ppid}/comm`, valid as long as the parent is still alive at evaluation
    /// time — true in the vast majority of cases, the child executing right after the
    /// fork.
    ///
    /// `generation` is the incarnation of `pid` the caller means ([`PidFact`]): a
    /// cached name recorded for a different incarnation is a recycled pid's
    /// inheritance, not an answer, and falls through to the `/proc` read (#519).
    pub(crate) fn resolve_comm(&self, pid: u32, generation: Option<u64>) -> Option<String> {
        if let Some(comm) = PidFact::current(&self.pid_comm, pid, generation) {
            return Some(comm.to_string());
        }
        std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|s| s.trim_end().to_string())
    }

    /// What the rules know a pid is called: its comm and the basename of its image path (the
    /// comm is cut to 15 bytes), **from both sources**: what an exec event recorded and what
    /// `/proc` says now. For the target of `prlimit`, where no event names the incarnation, so no
    /// generation is compared. The union, not the first answer: the cache is never cleared when
    /// a process exits, so a pid reused by a process that never exec'd would otherwise answer
    /// with the old name, and a target already ended by `--cpu=1:1` has no `/proc` entry left.
    /// The caller alerts on any of them being a listed tool. Empty when nothing is known.
    pub(crate) fn names_of_pid(&self, pid: u32) -> Vec<String> {
        let basename = |path: &str| {
            path.rsplit(['/', '\\'])
                .next()
                .map(|base| base.trim_end_matches(" (deleted)").to_owned())
        };
        let cached_comm = PidFact::current(&self.pid_comm, pid, None).map(str::to_owned);
        let cached_image = PidFact::current(&self.pid_image_path, pid, None).and_then(basename);
        let live_comm = std::fs::read_to_string(format!("/proc/{pid}/comm"))
            .ok()
            .map(|comm| comm.trim_end().to_owned());
        let live_image = std::fs::read_link(format!("/proc/{pid}/exe"))
            .ok()
            .and_then(|path| basename(&path.to_string_lossy()));
        let mut names: Vec<String> = Vec::new();
        for name in [cached_comm, cached_image, live_comm, live_image]
            .into_iter()
            .flatten()
        {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names
    }

    /// T1059 — a shell executed directly by a web or database service process.
    /// Originally web-server-only (`nginx`/`apache2`/`httpd`); extended to
    /// `mysqld`/`mariadbd`/`postgres` and (by prefix) `php-fpm*` for issue
    /// #478's Level 1 — see [`SERVICE_COMMS`] and [`SERVICE_COMM_PREFIXES`]'s
    /// docs for why each needs its own matching.
    fn check_web_server_spawns_shell(&self, event: &ExecEvent) -> Option<Alert> {
        let comm = event.meta.comm.as_str();
        if !SHELL_COMMS.contains(&comm) {
            return None;
        }
        let parent_comm =
            self.resolve_comm(event.meta.ppid, event.meta.parent_process_generation)?;
        let is_service = SERVICE_COMMS.iter().any(|w| parent_comm == *w)
            || SERVICE_COMM_PREFIXES
                .iter()
                .any(|p| parent_comm.starts_with(p));
        if !is_service {
            return None;
        }
        Some(Alert {
            technique: "T1059",
            severity: Severity::Medium,
            message: format!(
                "pid={} comm={} executed directly by ppid={} comm={parent_comm} (service) — suspicious process lineage",
                event.meta.pid, comm, event.meta.ppid,
            ),
        })
    }

    // ── Windows rules ────────────────────────────────────────────────────────

    /// T1059 — same process spawned N times in X seconds by the same parent.
    ///
    /// Windows only. The exclusion lists below are Windows `.exe` names dated to
    /// Windows lab captures, and the rule has no comm allowlist — so on Linux it
    /// fires on any script that re-spawns the same helper a few times in a loop
    /// (#159: `for i in 1..3; do sh -c …; done` trips 3 spawns of `sh` in <30s).
    /// A Linux respawn that matters surfaces through the web-shell lineage (T1059),
    /// download→exec (T1105), or the correlator's respawn+connect rule; a
    /// Linux-calibrated SELF-SPAWN would be its own pass.
    ///
    /// False positives documented in lab (2026-08-24/25): MpCmdRun.exe, WerFault.exe,
    /// RuntimeBroker.exe — excluded via `SELF_SPAWN_EXCLUSIONS` /
    /// `SELF_SPAWN_PARENT_EXCLUSIONS`. The agent's own children (issue #403,
    /// 2026-09-23) — excluded via `AGENT_CHILD_EXCLUSIONS`, gated on
    /// [`Self::seed_own_pid`].
    ///
    /// Three same-name children of one parent in 30s is routine when both sides
    /// are system images (a service host, an interactive shell running `schtasks`
    /// or the operator's `cli`; #432), so that pair needs
    /// [`SELF_SPAWN_TRUSTED_THRESHOLD`]. Either side outside a trusted path, or
    /// unknown, keeps [`SELF_SPAWN_THRESHOLD`]: a dropped payload respawning
    /// itself, or dropping a system `LOLBin` in a loop, is exactly the signal.
    /// So does a script-host child ([`SELF_SPAWN_SCRIPT_HOSTS`]), whatever the
    /// paths: a system shell looping `powershell.exe` is how a malicious script
    /// respawns itself without dropping a binary.
    fn check_self_spawn(&mut self, event: &ExecEvent) -> Option<Alert> {
        if !matches!(event.meta.user, User::Windows { .. }) {
            return None;
        }
        let comm = event.meta.comm.clone();
        // The agent's own known children (issue #403): wevtutil.exe/auditpol.exe
        // spawned by the Event Log sensor's poll loop. Gated on the ppid matching
        // the agent's own seeded pid, not just the name — ppid alone is spoofable
        // (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`), so this must stay narrow.
        if self.own_pid == Some(event.meta.ppid)
            && AGENT_CHILD_EXCLUSIONS
                .iter()
                .any(|&e| comm.eq_ignore_ascii_case(e))
            && policy::name_exclusion_applies(Some(event.image_path.as_str()))
        {
            return None;
        }
        // Name alone is a bypass: a payload renamed `svchost.exe` in %TEMP% must
        // not inherit the exclusion — the image must live where the real binary
        // does (user finding; signature-based identity is the follow-up issue).
        if SELF_SPAWN_EXCLUSIONS
            .iter()
            .any(|&e| comm.eq_ignore_ascii_case(e))
            && policy::name_exclusion_applies(Some(event.image_path.as_str()))
            && policy::parent_exclusion_applies(&comm, event.parent_comm.as_deref())
        {
            return None;
        }
        // Parent-side exclusion: some system processes legitimately spawn the same
        // child in a loop (e.g. RuntimeBroker.exe → powershell.exe for UWP tasks).
        let parent_comm = PidFact::current(
            &self.pid_comm,
            event.meta.ppid,
            event.meta.parent_process_generation,
        )
        .unwrap_or_default()
        .to_string();
        if SELF_SPAWN_PARENT_EXCLUSIONS
            .iter()
            .any(|&e| parent_comm.eq_ignore_ascii_case(e))
            && policy::name_exclusion_applies(event.parent_image_path.as_deref())
        {
            return None;
        }
        // A multi-process browser forks a burst of same-named renderer/GPU/utility
        // children of its own broker (benign-browser-launch, #432-style). Excluded
        // only when both the child and the forking parent are a browser image at a
        // trusted install path: a renamed msedge.exe in %TEMP% still alerts, as does
        // any non-browser self-spawn burst (`SELF_SPAWN_BROWSER_IMAGES`).
        if is_trusted_browser(Some(&event.image_path))
            && is_trusted_browser(event.parent_image_path.as_deref())
        {
            return None;
        }
        let ts = event.meta.timestamp_ns;
        let key = (event.meta.ppid, comm.clone());
        let entry = self
            .self_spawn
            .get_or_insert_with(key, SlidingCounter::default);
        let count = entry.record(ts, SELF_SPAWN_WINDOW_NS);
        let script_host = SELF_SPAWN_SCRIPT_HOSTS
            .iter()
            .any(|&h| comm.eq_ignore_ascii_case(h));
        let threshold = if !script_host
            && is_known_trusted(Some(&event.image_path))
            && is_known_trusted(event.parent_image_path.as_deref())
        {
            SELF_SPAWN_TRUSTED_THRESHOLD
        } else {
            SELF_SPAWN_THRESHOLD
        };
        if count >= threshold && entry.try_alert(ts, SELF_SPAWN_WINDOW_NS) {
            return Some(Alert {
                technique: "T1059",
                severity: Severity::Medium,
                message: format!(
                    "pid={} comm={comm} spawned {count}x in {}s by ppid={} — suspected self-spawn",
                    event.meta.pid,
                    SELF_SPAWN_WINDOW_NS / 1_000_000_000,
                    event.meta.ppid,
                ),
            });
        }
        None
    }

    /// T1204/T1059 — Office/PDF application spawning an interpreter (macro/exploit).
    /// `resolve_comm` reads `pid_comm` then `/proc` as a fallback (Linux) — returns None
    /// on Windows if the parent has not yet sent an `ExecEvent`, which silently disables
    /// this rule for that case (mitigated by `seed_pid_comm` at startup).
    fn check_parent_suspect(&self, event: &ExecEvent) -> Option<Alert> {
        let comm = event.meta.comm.as_str();
        if !SUSPECT_CHILDREN_WIN
            .iter()
            .any(|&e| comm.eq_ignore_ascii_case(e))
        {
            return None;
        }
        let parent_comm =
            self.resolve_comm(event.meta.ppid, event.meta.parent_process_generation)?;
        if !SUSPECT_PARENTS_WIN
            .iter()
            .any(|&p| parent_comm.eq_ignore_ascii_case(p))
        {
            return None;
        }
        Some(Alert {
            technique: "T1204/T1059",
            severity: Severity::High,
            message: format!(
                "pid={} comm={comm} spawned by ppid={} comm={parent_comm} — Office→interpreter lineage",
                event.meta.pid, event.meta.ppid,
            ),
        })
    }

    /// T1218/T1127 — `LOLBin` spawned by a non-dev parent (shellcode execution proxy).
    fn check_lolbin(&self, event: &ExecEvent) -> Option<Alert> {
        let comm = event.meta.comm.as_str();
        if !LOLBINS.iter().any(|&l| comm.eq_ignore_ascii_case(l)) {
            return None;
        }
        let parent_comm =
            self.resolve_comm(event.meta.ppid, event.meta.parent_process_generation)?;
        if LOLBIN_LEGIT_PARENTS
            .iter()
            .any(|&p| parent_comm.eq_ignore_ascii_case(p))
        {
            return None;
        }
        Some(Alert {
            technique: "T1218/T1127",
            severity: Severity::Medium,
            message: format!(
                "pid={} comm={comm} (LOLBin) spawned by ppid={} comm={parent_comm}",
                event.meta.pid, event.meta.ppid,
            ),
        })
    }

    /// The lineage this exec belongs to (see [`crate::recon`]): the parent, or the parent of a
    /// one-shot wrapper the parent is. Records a wrapper's own lineage for its children and
    /// this process's lineage for the rules that see it later.
    fn record_lineage(&mut self, event: &ExecEvent) -> crate::recon::Lineage {
        use crate::recon::{self, ExecLineage, Wrapper};

        let ppid = event.meta.ppid;
        let lineage = Wrapper::lineage_for(
            self.recon_wrappers.peek(&ppid),
            event.meta.parent_process_generation,
        )
        .unwrap_or((ppid, event.meta.parent_process_generation));
        if recon::is_one_shot_wrapper(event) {
            self.recon_wrappers.insert(
                event.meta.pid,
                Wrapper {
                    generation: event.meta.process_generation,
                    lineage,
                },
            );
        }
        self.exec_lineage.insert(
            event.meta.pid,
            ExecLineage {
                generation: event.meta.process_generation,
                lineage,
            },
        );
        lineage
    }

    /// RECON-BURST (T1057/T1082/T1016/T1087, #378): six distinct discovery commands
    /// across three categories from one lineage in 30 s. See [`crate::recon`] for what
    /// counts, what a lineage is, and the false positives accepted.
    fn check_recon_burst(
        &mut self,
        event: &ExecEvent,
        lineage: crate::recon::Lineage,
    ) -> Option<Alert> {
        use crate::recon;

        let (command, category) = recon::discovery(event)?;
        let burst = self
            .recon_burst
            .get_or_insert_with(lineage, recon::ReconWindow::default)
            .record(command, category, event.meta.timestamp_ns)?;
        Some(Alert {
            technique: recon::RECON_BURST_TECHNIQUE,
            severity: Severity::Low,
            message: format!(
                "pid={} comm={}: lineage of pid={} ran {} distinct discovery commands ({}) \
                 across {} categories in {}s — reconnaissance, by hand or by script",
                event.meta.pid,
                event.meta.comm,
                lineage.0,
                burst.commands.len(),
                burst.commands.join(", "),
                burst.categories,
                recon::RECON_BURST_WINDOW_NS / 1_000_000_000,
            ),
        })
    }

    /// SECURITY-DISCOVERY (T1518.001, #378): three distinct security-software discovery
    /// commands from one lineage in 60 s: the posture questions (`getenforce`, `csrutil
    /// status`, `Get-MpComputerStatus`, `netsh advfirewall show`, `fltmc`) and lookups of a
    /// named security product (`ps | grep falcon`, `sc query windefend`). One command is
    /// what a hardening check does; three different ones in a minute is a host being sized
    /// up. Low: compliance scanners (`OpenSCAP`, lynis, Qualys-style audits) run the same set.
    fn check_security_discovery(
        &mut self,
        event: &ExecEvent,
        lineage: crate::recon::Lineage,
    ) -> Option<Alert> {
        use crate::recon::{SECURITY_DISCOVERY_THRESHOLD, SECURITY_DISCOVERY_WINDOW_NS};

        let label = crate::recon::security_discovery(event)?;
        let ts = event.meta.timestamp_ns;
        let entry = self
            .security_discovery
            .get_or_insert_with(lineage, SlidingDistinct::default);
        let distinct = entry.record(label, ts, SECURITY_DISCOVERY_WINDOW_NS);
        if distinct >= SECURITY_DISCOVERY_THRESHOLD
            && entry.try_alert(ts, SECURITY_DISCOVERY_WINDOW_NS)
        {
            let seen: Vec<&str> = entry.values().copied().collect();
            return Some(Alert {
                technique: "T1518.001",
                severity: Severity::Low,
                message: format!(
                    "pid={} comm={}: lineage of pid={} ran {distinct} distinct security-software \
                     discovery commands ({}) in {}s — the host's defences being sized up",
                    event.meta.pid,
                    event.meta.comm,
                    lineage.0,
                    seen.join(", "),
                    SECURITY_DISCOVERY_WINDOW_NS / 1_000_000_000,
                ),
            });
        }
        None
    }

    /// SERVICE-STOP-BURST (T1489, #381): five distinct services stopped from one lineage in
    /// 60 s, the pre-ransomware tell. An exec that names several services (`systemctl stop a
    /// b c`, `Stop-Service a,b,c`) counts each. See [`crate::servicestop`] for what counts and
    /// the false positives accepted. Medium. Not joined to the ransomware reflex or the
    /// damage manifest, which consume T1486 alerts only.
    fn check_service_stop_burst(
        &mut self,
        event: &ExecEvent,
        lineage: crate::recon::Lineage,
    ) -> Option<Alert> {
        use crate::servicestop::{SERVICE_STOP_THRESHOLD, SERVICE_STOP_WINDOW_NS};

        let stopped = crate::servicestop::services_stopped(event);
        if stopped.is_empty() {
            return None;
        }
        let ts = event.meta.timestamp_ns;
        let entry = self
            .service_stop
            .get_or_insert_with(lineage, SlidingDistinct::default);
        let mut distinct = 0;
        for name in stopped {
            distinct = entry.record(name, ts, SERVICE_STOP_WINDOW_NS);
        }
        if distinct >= SERVICE_STOP_THRESHOLD {
            // Refreshed while the burst goes on, not only at the alert: a burst that runs
            // past one window is still the burst a later mass rename follows.
            self.burst_marks.insert(
                lineage,
                crate::impactctx::BurstMark {
                    at_ns: ts,
                    services: distinct,
                },
            );
        }
        if distinct >= SERVICE_STOP_THRESHOLD && entry.try_alert(ts, SERVICE_STOP_WINDOW_NS) {
            let seen: Vec<&str> = entry.values().map(String::as_str).take(12).collect();
            return Some(Alert {
                technique: "T1489",
                severity: Severity::Medium,
                message: format!(
                    "pid={} comm={}: lineage of pid={} stopped {distinct} distinct services ({}{}) \
                     in {}s — the services a ransomware run stops first, or a maintenance window",
                    event.meta.pid,
                    event.meta.comm,
                    lineage.0,
                    seen.join(", "),
                    if distinct as usize > seen.len() {
                        ", ..."
                    } else {
                        ""
                    },
                    SERVICE_STOP_WINDOW_NS / 1_000_000_000,
                ),
            });
        }
        None
    }

    /// T1529 as case context (#973): a shutdown or reboot command from a lineage that already
    /// raised a T1486 or a T1490 finding within [`crate::impactctx::IMPACT_TO_SHUTDOWN_WINDOW_NS`].
    /// Without such a finding it returns nothing and records nothing, so a reboot is never a
    /// finding of its own. Also arms the lineages of a T1490 command. Low, once per finding.
    /// See [`crate::impactctx`] for what counts as a shutdown and why.
    fn check_shutdown_context(
        &mut self,
        event: &ExecEvent,
        lineage: crate::recon::Lineage,
    ) -> Option<Alert> {
        use crate::impactctx::{IMPACT_TO_SHUTDOWN_WINDOW_NS, shutdown_command};

        let ts = event.meta.timestamp_ns;
        if crate::stateless::check_recovery_inhibit(event).is_some() {
            self.mark_impact(
                Some(lineage),
                event.meta.pid,
                event.meta.process_generation,
                ts,
                "T1490",
            );
            return None;
        }
        let command = shutdown_command(event)?;
        let mark = self.impact_marks.get_mut(&lineage)?;
        if ts < mark.at_ns || ts - mark.at_ns > IMPACT_TO_SHUTDOWN_WINDOW_NS || mark.reported {
            return None;
        }
        mark.reported = true;
        Some(Alert {
            technique: "T1529",
            severity: Severity::Low,
            message: format!(
                "pid={} comm={}: `{command}` run {}s after a {} finding from the lineage of \
                 pid={} — context for that case, not a finding of its own (the command was \
                 seen, the host going down is not confirmed)",
                event.meta.pid,
                event.meta.comm,
                (ts - mark.at_ns) / 1_000_000_000,
                mark.technique,
                lineage.0,
            ),
        })
    }

    /// Remembers a T1486 or T1490 finding for the lineages that can own what follows it.
    fn mark_impact(
        &mut self,
        exec_lineage: Option<crate::recon::Lineage>,
        pid: u32,
        generation: Option<u64>,
        ts: u64,
        technique: &'static str,
    ) {
        for lineage in crate::impactctx::armed_lineages(exec_lineage, pid, generation) {
            self.impact_marks.insert(
                lineage,
                crate::impactctx::ImpactMark {
                    at_ns: ts,
                    technique,
                    reported: false,
                },
            );
        }
    }

    /// For the T1486 findings of one file event: tells each whether a SERVICE-STOP-BURST from
    /// the same lineage preceded it (corroboration, message only: technique, severity and
    /// thresholds are untouched, so the damage manifest and the reflex read what they always
    /// read), and arms the lineages for [`Self::check_shutdown_context`].
    fn note_t1486(&mut self, meta: &schema::EventMeta, alerts: &mut [Alert]) {
        use crate::{impactctx::BURST_TO_RENAME_WINDOW_NS, recon::ExecLineage};

        let ts = meta.timestamp_ns;
        let exec_lineage =
            ExecLineage::current(self.exec_lineage.peek(&meta.pid), meta.process_generation);
        for alert in alerts.iter_mut().filter(|a| a.technique == "T1486") {
            let burst =
                crate::impactctx::armed_lineages(exec_lineage, meta.pid, meta.process_generation)
                    .filter_map(|l| self.burst_marks.peek(&l).map(|m| (l, *m)))
                    .filter(|(_, m)| ts >= m.at_ns && ts - m.at_ns <= BURST_TO_RENAME_WINDOW_NS)
                    .max_by_key(|(_, m)| m.at_ns);
            if let Some((l, m)) = burst {
                alert.message.push_str(&format!(
                    " — corroborated: the lineage of pid={} stopped {} distinct services \
                     (SERVICE-STOP-BURST, T1489) {}s earlier",
                    l.0,
                    m.services,
                    (ts - m.at_ns) / 1_000_000_000,
                ));
            }
            self.mark_impact(exec_lineage, meta.pid, meta.process_generation, ts, "T1486");
        }
    }

    /// SSH-FANOUT (T1021.004, #378): outbound SSH to eight distinct hosts from one lineage in
    /// 60 s. The lineage is the one the connecting process was exec'd under, so a loop that
    /// runs `ssh host cmd` per host (one process, one connect each) adds up where a per-pid
    /// counter such as SCAN-SPREAD sees one connection per process. Whether the lineage is
    /// interactive is not observable here, so a human typing eight `ssh` commands in a
    /// minute is indistinguishable from a script; what fires in practice is `pssh` and
    /// similar fleet tools run from one shell, the accepted cost. Loopback is not counted.
    /// A process the rules never saw exec'd (started before the agent) has no lineage and is
    /// not counted.
    fn check_ssh_fanout(&mut self, event: &ConnectEvent) -> Option<Alert> {
        use crate::recon::{ExecLineage, SSH_FANOUT_THRESHOLD, SSH_FANOUT_WINDOW_NS, SSH_PORT};

        if event.dport != SSH_PORT || event.daddr.is_loopback() || event.daddr.is_unspecified() {
            return None;
        }
        let lineage = ExecLineage::current(
            self.exec_lineage.peek(&event.meta.pid),
            event.meta.process_generation,
        )?;
        let ts = event.meta.timestamp_ns;
        let entry = self
            .ssh_fanout
            .get_or_insert_with(lineage, SlidingDistinct::default);
        let distinct = entry.record(event.daddr, ts, SSH_FANOUT_WINDOW_NS);
        if distinct >= SSH_FANOUT_THRESHOLD && entry.try_alert(ts, SSH_FANOUT_WINDOW_NS) {
            return Some(Alert {
                technique: "T1021.004",
                severity: Severity::Medium,
                message: format!(
                    "pid={} comm={}: lineage of pid={} opened SSH sessions to {distinct} distinct \
                     hosts in {}s — lateral movement by script, or a fleet tool run from one shell",
                    event.meta.pid,
                    event.meta.comm,
                    lineage.0,
                    SSH_FANOUT_WINDOW_NS / 1_000_000_000,
                ),
            });
        }
        None
    }

    /// T1059.004 — a base64 decode on the command line (the stateless
    /// [`check_base64_decode`](crate::stateless::check_base64_decode) heuristic),
    /// suppressed when the process sits inside a package manager's tree. `apt-get
    /// update`/`install` decodes its signing keys with 36 `base64 -d` children per run
    /// (benign-apt corpus, debian12, 2026-11-30: the tree is `apt-get →
    /// /usr/lib/apt/methods/gpgv → /usr/bin/apt-key → base64 -d`), identical at the
    /// single-exec level to an attacker's stager; the clean separator is the lineage, read by
    /// **image** so a spoofed `comm` cannot borrow the suppression.
    ///
    /// Two sources of that image, both anti-spoof and neither trusting `comm`:
    /// - the **direct parent**, from [`ExecEvent::parent_image_path`] — the sensor's live
    ///   `/proc/<ppid>/exe` read at exec time, present even when the parent's own exec event
    ///   was lost. It has to be: under the apt burst every one of the 36 `apt-key` parents is
    ///   so short-lived that none of their exec events survived the ring buffer, so the
    ///   recorded lineage could not climb to them (lab finding, 2026-12-01).
    /// - the **recorded lineage** ([`Self::lineage_rooted_in_package_manager`]), which climbs
    ///   past one-shot shell wrappers to cover a deeper ancestor whose exec *was* seen (a
    ///   `dpkg → <maintainer-script shell> → base64` install path).
    ///
    /// Runs here, not in [`evaluate_exec`](crate::evaluate_exec), because it needs the
    /// process-fact tables — the same reason as
    /// [`check_ld_preload_hijack`](crate::stateless::check_ld_preload_hijack).
    fn check_base64_decode(
        &self,
        event: &ExecEvent,
        lineage: crate::recon::Lineage,
    ) -> Option<Alert> {
        let alert = crate::stateless::check_base64_decode(event)?;
        if crate::stateless::image_is_package_manager(event.parent_image_path.as_deref())
            || self.lineage_rooted_in_package_manager(lineage)
        {
            return None;
        }
        Some(alert)
    }

    /// Whether walking the exec lineage upward from `lineage` reaches a genuine
    /// package-manager process, identified by its exec-time **image** at a trusted system
    /// path ([`crate::stateless::image_is_package_manager`]), never by `comm`.
    ///
    /// The walk follows the real ppid lineage the recon rules already track
    /// ([`crate::recon`]), with one-shot shell wrappers collapsed, so both `apt-get → sh -c
    /// → base64` and `dpkg → <postinst shell> → base64` resolve to the package manager,
    /// while the attack shapes (`base64 … | sh` and `sh -c '… | base64 -d'` from a scenario
    /// shell) never do. An attacker cannot forge an ancestor's image path. With root, though,
    /// a payload can be a descendant of a genuine apt transaction: an APT hook
    /// (`DPkg::Pre-Invoke`, `APT::Update::Pre-Invoke`) is a command `apt-get` runs as its own
    /// child. The persistence gate therefore uses the narrower
    /// [`Self::persistence_write_from_package_install`]; the other gates keep this walk.
    /// Bounded by
    /// [`PACKAGE_MANAGER_ANCESTRY_DEPTH`]; a process the rules never saw exec'd (started
    /// before the agent, or whose exec the ring buffer dropped) has no recorded lineage and
    /// ends the walk — the direct-parent check above is what then carries the decision.
    fn lineage_rooted_in_package_manager(&self, lineage: crate::recon::Lineage) -> bool {
        self.nearest_package_manager(lineage).is_some()
    }

    /// The nearest genuine package manager on the recorded lineage from `lineage` upward, the
    /// process itself included ([`Self::lineage_rooted_in_package_manager`]'s walk): its
    /// incarnation and image.
    fn nearest_package_manager(
        &self,
        lineage: crate::recon::Lineage,
    ) -> Option<(crate::recon::Lineage, &str)> {
        let mut ancestor = Some(lineage);
        for _ in 0..PACKAGE_MANAGER_ANCESTRY_DEPTH {
            let (pid, generation) = ancestor?;
            let image = PidFact::current(&self.pid_image_path, pid, generation);
            if crate::stateless::image_is_package_manager(image) {
                return image.map(|image| ((pid, generation), image));
            }
            ancestor = crate::recon::ExecLineage::current(self.exec_lineage.peek(&pid), generation);
        }
        None
    }

    /// Whether a persistence write is a package install's, for
    /// [`Self::check_persistence_write`]: the nearest package manager on the writer's lineage
    /// ([`Self::nearest_package_manager`], the writer itself included) is a genuine distribution
    /// OS package installer ([`policy::image_is_os_package_installer`]: `dpkg`, `rpm`, `dnf`,
    /// `yum`, `zypper`, `pacman` or `apk` directly under `/usr/bin/`, `/usr/sbin/`, `/bin/` or
    /// `/sbin/`) that was not given a hook/command flag on its command line
    /// ([`policy::argv_names_package_manager_hook`]).
    ///
    /// This excludes:
    /// - any masqueraded binary under `/usr/local/bin/`, `/opt/` or `/usr/share/`;
    /// - APT front ends (`apt`, `apt-get`, `aptitude`) and APT methods (`/usr/lib/apt/methods/*`),
    ///   while keeping `apt-get → dpkg → <postinst shell> → cp` exempt because the walk meets
    ///   `/usr/bin/dpkg` first;
    /// - language/third-party package managers (`pip`, `pip2`, `pip3`, `npm`, `snap`, `snapd`),
    ///   which run arbitrary package-author code (`setup.py`, `postinstall`);
    /// - `dpkg`, `rpm` or `pacman` invoked with hook/command flags (`--post-invoke`, `--eval`,
    ///   `--rcfile`, `--hookdir`, …), recorded at exec.
    fn persistence_write_from_package_install(&self, lineage: crate::recon::Lineage) -> bool {
        let Some(((pid, generation), image)) = self.nearest_package_manager(lineage) else {
            return false;
        };
        if !policy::image_is_os_package_installer(Some(image)) {
            return false;
        }
        !self
            .hooked_package_managers
            .peek(&pid)
            .is_some_and(|&recorded| same_incarnation(recorded, generation))
    }

    /// T1134.004 — Parent PID Spoofing, gated on the true creator's image so a
    /// legitimate reparent does not read as an evasion (#91, the agent#444 follow-up).
    ///
    /// The sensor flags the claimed-vs-creator mismatch
    /// ([`crate::stateless::check_parent_pid_spoof`]); the same mismatch arises
    /// innocently when a trusted Windows service reparents a process it creates —
    /// Defender's `MsMpEng.exe` reparents `MpSigStub.exe` on a platform update, UAC's
    /// `AppInfo` reparents the elevated process to the requester. The alert is suppressed
    /// only when the **true creator's** image (never the spoofable claim) is one of those
    /// services at a trusted system path
    /// ([`crate::stateless::is_legitimate_reparenting_service`]).
    ///
    /// Runs here, not in [`evaluate_exec`](crate::evaluate_exec), because it needs the
    /// true creator's image — the same reason as [`Self::check_base64_decode`]. That image
    /// is [`ExecEvent::parent_image_path`], which on Windows is the sensor's read of the
    /// header creator (`meta.ppid`) at the child's start, present even when the long-lived
    /// service's own exec predates the agent; the pid→image table is the fallback for the
    /// incarnation the rules did see.
    fn check_parent_pid_spoof(&self, event: &ExecEvent) -> Option<Alert> {
        let alert = crate::stateless::check_parent_pid_spoof(event)?;
        let true_creator_image = event
            .parent_image_path
            .as_deref()
            .filter(|path| !path.is_empty())
            .or_else(|| {
                PidFact::current(
                    &self.pid_image_path,
                    event.meta.ppid,
                    event.meta.parent_process_generation,
                )
            });
        if crate::stateless::is_legitimate_reparenting_service(true_creator_image) {
            return None;
        }
        Some(alert)
    }

    /// To be called for every `ExecEvent` in the stream, in chronological order.
    /// Updates the state (pid→comm table) after evaluation, so a process cannot match
    /// itself.
    pub fn on_exec(&mut self, event: &ExecEvent) -> Vec<Alert> {
        let mut alerts = Vec::new();
        alerts.extend(self.check_web_server_spawns_shell(event));
        alerts.extend(self.downloads.on_exec(event));
        alerts.extend(self.check_self_spawn(event));
        alerts.extend(self.check_parent_pid_spoof(event));
        alerts.extend(self.check_parent_suspect(event));
        alerts.extend(self.check_lolbin(event));
        alerts.extend(self.memfd.check_memfd_exec(event));
        self.proc_mem.on_exec(event);
        let lineage = self.record_lineage(event);
        alerts.extend(self.check_base64_decode(event, lineage));
        alerts.extend(self.check_truncated_cmdline(event));
        alerts.extend(self.check_recon_burst(event, lineage));
        alerts.extend(self.check_security_discovery(event, lineage));
        alerts.extend(self.check_service_stop_burst(event, lineage));
        alerts.extend(crate::securitytool::check_security_tool_prlimit(
            event,
            |pid| self.names_of_pid(pid),
        ));
        self.unit_stops.on_exec(event);
        self.control_dropins.on_exec(event);
        alerts.extend(self.check_shutdown_context(event, lineage));
        alerts.extend(crate::stateless::check_ld_preload_hijack(
            event,
            &self.ld_trust_extra,
        ));

        let generation = event.meta.process_generation;
        self.pid_comm.insert(
            event.meta.pid,
            PidFact::new(generation, event.meta.comm.clone()),
        );
        self.pid_image_path.insert(
            event.meta.pid,
            PidFact::new(generation, event.image_path.clone()),
        );
        if policy::image_is_package_manager(Some(event.image_path.as_str()))
            && policy::argv_names_package_manager_hook(
                Some(event.image_path.as_str()),
                &crate::recon::args_cased(event),
            )
        {
            self.hooked_package_managers
                .insert(event.meta.pid, generation);
        } else {
            self.hooked_package_managers.remove(&event.meta.pid);
        }
        // Recorded at exec, where the image and argv are both in hand and neither is yet
        // the running process's to rewrite; read later by the scan rules when a connect
        // arrives. A re-exec into a non-manager removes the pid, so only the incarnation
        // that is the package manager is shielded.
        if policy::exec_is_package_manager(Some(event.resolved_image_path()), &event.argv) {
            self.package_managers.insert(event.meta.pid, generation);
        } else {
            self.package_managers.remove(&event.meta.pid);
        }
        self.record_initramfs_tree(event);
        self.identity.record_exec(event);
        self.set_times.advance_clock(event.meta.timestamp_ns);
        self.shadow_reads.advance_clock(event.meta.timestamp_ns);
        alerts
    }

    /// The exec findings that wait for the image's signature (#441): today
    /// T1204.002, a downloaded file run within the mark window. To be called
    /// for every `ExecEvent`, beside [`Self::on_exec`]. The
    /// caller resolves each with the enrichment's verdict, or calls
    /// [`SignatureGatedAlert::unverified`] when it cannot wait for one.
    pub fn on_exec_signature_gated(&mut self, event: &ExecEvent) -> Option<SignatureGatedAlert> {
        self.downloads.check_quarantined_exec(event)
    }

    /// To be called for every `ConnectEvent` in the stream (mainly Windows ETW).
    pub fn on_connect(&mut self, event: &ConnectEvent) -> Vec<Alert> {
        let mut alerts = self.network.on_connect(event, &self.package_managers);
        alerts.extend(self.check_ssh_fanout(event));
        alerts
    }

    /// To be called for every `NetworkFlowEvent` in the stream (Linux conntrack
    /// polling, issue #92) — see [`NetworkState::on_network_flow`].
    pub fn on_network_flow(&mut self, event: &NetworkFlowEvent) -> Vec<Alert> {
        self.network.on_network_flow(event, &self.pid_image_path)
    }

    /// To be called for every `DnsQueryEvent` in the stream (the Linux `getaddrinfo` probe,
    /// opt-in; the Windows DNS-Client provider; the macOS network extension). Never alerts: it
    /// remembers that this pid resolved a listed storage or paste service to these addresses,
    /// for EGRESS-DOMAIN to join with the volume it later sends there.
    pub fn on_dns_query(&mut self, event: &DnsQueryEvent) {
        self.network.on_dns_query(event);
    }

    /// To be called for every `ListenPortEvent` in the stream (Linux `sock_diag`
    /// polling, issue #92) — see [`DriftState::check_listen_port_drift`].
    pub fn on_listen_port(&mut self, event: &ListenPortEvent) -> Vec<Alert> {
        let image = PidFact::current(
            &self.pid_image_path,
            event.meta.pid,
            event.meta.process_generation,
        );
        self.drift
            .check_listen_port_drift(event, image)
            .into_iter()
            .collect()
    }

    /// To be called for every `SocketListenEvent` in the stream (the Linux probe on
    /// `listen(2)`) — see [`DriftState::check_socket_listen_drift`].
    pub fn on_socket_listen(&mut self, event: &schema::SocketListenEvent) -> Vec<Alert> {
        self.drift
            .check_socket_listen_drift(event)
            .into_iter()
            .collect()
    }

    /// To be called for every `PolicyDenialEvent` in the stream (`SELinux` AVC
    /// on Linux issue #297, AppLocker/WDAC on Windows issue #283) — see
    /// [`DriftState::check_policy_denial_drift`].
    pub fn on_policy_denial(&mut self, event: &PolicyDenialEvent) -> Vec<Alert> {
        self.drift
            .check_policy_denial_drift(event)
            .into_iter()
            .collect()
    }

    /// To be called for every `LdapSearchEvent` (Windows, #364): the
    /// directory-enumeration sweep, many distinct searches from one process
    /// in a short window. The single-search rules are
    /// [`crate::evaluate_ldap_search`].
    pub fn on_ldap_search(&mut self, event: &schema::LdapSearchEvent) -> Vec<Alert> {
        self.ldap_burst.observe(event).into_iter().collect()
    }

    /// To be called for every `AuthEvent` in the stream: FIRST-SEEN-LOGON and ODD-HOUR-LOGON
    /// (T1078) on a successful logon, the failure burst (T1110), and the RDP (T1021.001) and
    /// `sudo`/`su` (T1548.003 / T1110.001) failure-then-success joins; see
    /// [`AuthState::on_auth`].
    pub fn on_auth(&mut self, event: &AuthEvent) -> Vec<Alert> {
        self.auth.on_auth(event)
    }

    /// Tells the rules the host's local time as minutes east of UTC (`120` for UTC+2,
    /// `-300` for UTC-5), which turns ODD-HOUR-LOGON on. False when the offset is outside
    /// -720..=840, and the rule keeps what it had. A fixed offset, and it overrides the
    /// platform zone ([`Self::set_local_zone`]): a host that changes its offset with daylight
    /// saving is an hour out for half the year under this one.
    pub fn set_local_utc_offset_minutes(&mut self, minutes: i32) -> bool {
        self.auth.odd_hours.set_offset_minutes(minutes)
    }

    /// Declares the local hours `[start, end)` in which a logon is ordinary for ODD-HOUR-LOGON
    /// (<https://github.com/synthaea-lab/agent/issues/64>); `start > end` wraps midnight (`22, 6`, a night shift). False, and the window
    /// keeps what it had, unless `start` is 0 to 23, `end` 1 to 24 and they differ. The default is
    /// [`WORK_HOURS_LOCAL`](crate::exclusions::WORK_HOURS_LOCAL).
    pub fn set_work_hours(&mut self, start: u32, end: u32) -> bool {
        self.auth.odd_hours.set_work_hours(start, end)
    }

    /// Declares the accounts whose odd-hour logons are expected (<https://github.com/synthaea-lab/agent/issues/64>): on-call staff, a
    /// schedule's service or batch account. ODD-HOUR-LOGON skips them; FIRST-SEEN-LOGON does not.
    /// An entry is `NAME` or `NAME|SID` (see `OddHours::set_exempt_accounts`); at most 64 are
    /// kept, a blank, over-long or malformed one is dropped, and the number kept is returned.
    /// Replaces the previous list; empty by default, so nothing is exempt until the operator says so.
    pub fn set_odd_hour_exempt_accounts(&mut self, accounts: &[String]) -> usize {
        self.auth.odd_hours.set_exempt_accounts(accounts)
    }

    /// Odd-hour logons the exempt list has suppressed since the agent started (<https://github.com/synthaea-lab/agent/issues/64>); read by the
    /// tests, and visible in production through the `skips` field of the info line of `OddHours`.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn odd_hour_exempt_skips(&self) -> u64 {
        self.auth.odd_hours.exempt_skips()
    }

    /// Gives the rules the host's platform time zone (<https://github.com/synthaea-lab/agent/issues/15>): `zone` maps an instant (seconds
    /// since the Unix epoch) to minutes east of UTC at that instant, so a logon either side of a
    /// daylight-saving change is judged by the hour the host's clock showed. Turns ODD-HOUR-LOGON
    /// on. A fixed offset from [`Self::set_local_utc_offset_minutes`] overrides it whichever is
    /// set first. False, and the rule keeps what it had, when `zone` has no answer for `now_secs`.
    pub fn set_local_zone(&mut self, zone: crate::LocalOffsetAt, now_secs: i64) -> bool {
        self.auth.odd_hours.set_zone(zone, now_secs)
    }

    /// To be called for every `SessionEvent` in the stream (Windows Terminal
    /// Services, #285): a disconnected session reconnected from another
    /// client, T1563.002 (see the `session` module), or a successful RDP listener
    /// authentication after failures from that source, T1021.001.
    pub fn on_session(&mut self, event: &SessionEvent) -> Vec<Alert> {
        self.auth.on_session(event)
    }

    /// To be called for every `IdentityChangeEvent` in the stream (Linux, issue #266):
    /// SETUID-ROOT-REQUEST (T1548.001, #1041), see [`crate::privesc`]. A request for uid 0 is
    /// queued, not judged: its process's exec event arrives later than the request, so it is
    /// judged once the stream clock is [`crate::privesc::IDENTITY_DEFER_NS`] past it, against the
    /// image the pid (else its parent, for a child that forked and never exec'd) had **at the
    /// request's time**, never `comm`. Returns the requests that are now due, each with its own
    /// event so the alert is attributed to the right process; the sink also calls
    /// [`Self::take_due_identity_alerts`] after every exec, which moves the clock too.
    pub fn on_identity_change(
        &mut self,
        event: &schema::IdentityChangeEvent,
    ) -> Vec<(schema::IdentityChangeEvent, Alert)> {
        self.identity.on_identity_change(event)
    }

    /// UNEXPLAINED-UNIT-STOP (T1562.001, #1085), see [`crate::unitstop`]: the security-unit stops
    /// whose wait is over, judged, each with its own event so the alert is attributed to it. A
    /// stop is queued by [`Self::on_unit_stop`] and judged once the stream clock is
    /// [`crate::unitstop::START_WITHIN_NS`] past it; the sink calls this after every exec and
    /// unit stop, which are what move the clock.
    pub fn take_due_unit_stops(&mut self) -> Vec<(UnitStopEvent, Alert)> {
        self.unit_stops.take_due()
    }

    /// The queued identity requests whose wait is over, judged: see [`Self::on_identity_change`].
    pub fn take_due_identity_alerts(&mut self) -> Vec<(schema::IdentityChangeEvent, Alert)> {
        self.identity.take_due()
    }

    /// To be called for every `MemfdCreateEvent` in the stream (Linux, issue
    /// #265): records the creation the T1620 memfd-exec check needs, and fires for
    /// a `/proc/.../fd/<n>` exec that arrived first. See
    /// [`MemfdState::on_memfd_create`].
    pub fn on_memfd_create(&mut self, event: &MemfdCreateEvent) -> Vec<Alert> {
        self.memfd.on_memfd_create(event)
    }

    /// To be called for every `FileQuarantineEvent` in the stream (macOS ES,
    /// Windows ETW `Zone.Identifier`). Does not produce alerts directly —
    /// records the mark consumed by `check_quarantined_exec`.
    pub fn on_file_quarantine(&mut self, event: &FileQuarantineEvent) {
        self.downloads.on_file_quarantine(event);
    }

    /// To be called for every `BitsJobEvent` in the stream: records the job's
    /// file for the T1197 download→exec join
    /// ([`DownloadState::check_bits_download_exec`]). No alert on its own: BITS is
    /// also how browsers and updaters fetch their components.
    pub fn on_bits_job(&mut self, event: &BitsJobEvent) {
        self.downloads.on_bits_job(event);
    }

    /// To be called for every `ProcessAccessEvent` in the stream (Windows, <https://github.com/synthaea-lab/agent/issues/41>): LSASS-ACCESS
    /// (T1003.001, <https://github.com/synthaea-lab/agent/issues/45>), see [`crate::lsass`]. The caller's expected-reader exclusion reads
    /// its full image (exec-time, else the event's `caller_image_path`), never `comm`. One
    /// alert per (caller pid, process generation, outcome) per
    /// [`LSASS_ACCESS_ALERT_WINDOW_NS`].
    pub fn on_process_access(&mut self, event: &schema::ProcessAccessEvent) -> Vec<Alert> {
        let image = PidFact::current(
            &self.pid_image_path,
            event.meta.pid,
            event.meta.process_generation,
        )
        .filter(|path| !path.is_empty())
        .or(event.caller_image_path.as_deref());
        let Some(alert) = lsass::lsass_access_alert(event, image) else {
            return Vec::new();
        };
        let key = (
            event.meta.pid,
            event.meta.process_generation,
            event.status == 0,
        );
        let counter = self
            .lsass_access
            .get_or_insert_with(key, SlidingCounter::default);
        if !counter.try_alert(event.meta.timestamp_ns, LSASS_ACCESS_ALERT_WINDOW_NS) {
            return Vec::new();
        }
        vec![alert]
    }

    /// To be called for every `PtraceEvent` in the stream (Linux): T1055.008, a write into
    /// another process after attaching to it, see [`PtraceState::on_ptrace`].
    pub fn on_ptrace(&mut self, event: &schema::PtraceEvent) -> Vec<Alert> {
        self.ptrace.on_ptrace(event)
    }

    /// To be called for every `RemoteThreadEvent` in the stream (Windows, <https://github.com/synthaea-lab/agent/issues/41>):
    /// LSASS-REMOTE-THREAD (T1055, High, <https://github.com/synthaea-lab/agent/issues/45>, see [`crate::lsass`]) for a
    /// thread into LSASS, one per (creator pid, process generation) per
    /// [`LSASS_THREAD_ALERT_WINDOW_NS`]; REMOTE-THREAD (T1055, Medium, see
    /// [`crate::remote_thread`]) for any other, one per (creator pid, process generation, owner
    /// pid) per [`REMOTE_THREAD_ALERT_WINDOW_NS`].
    pub fn on_remote_thread(&mut self, event: &schema::RemoteThreadEvent) -> Vec<Alert> {
        let at = event.meta.timestamp_ns;
        let creator = (event.meta.pid, event.meta.process_generation);
        if let Some(alert) = lsass::lsass_remote_thread_alert(event) {
            let counter = self
                .lsass_threads
                .get_or_insert_with(creator, SlidingCounter::default);
            return alert_once(counter, at, LSASS_THREAD_ALERT_WINDOW_NS, alert);
        }
        let creator_image = PidFact::current(&self.pid_image_path, creator.0, creator.1)
            .filter(|path| !path.is_empty())
            .or(event.creator_image_path.as_deref());
        let Some(alert) = remote_thread::remote_thread_alert(event, creator_image) else {
            return Vec::new();
        };
        let counter = self.remote_threads.get_or_insert_with(
            (creator.0, creator.1, event.target_pid),
            SlidingCounter::default,
        );
        alert_once(counter, at, REMOTE_THREAD_ALERT_WINDOW_NS, alert)
    }

    /// To be called for every `RegistrySetEvent`. Reports a value set where Windows reads a
    /// program to start: RUN-KEY (T1547.001), WINLOGON-HELPER (T1547.004), IFEO-DEBUGGER
    /// (T1546.012, T1546.008), the other autostart locations, SERVICE-REGISTRY (T1574.011),
    /// COM-HIJACK (T1546.015) and FILE-ASSOCIATION (T1546.001), see
    /// [`crate::registry_autostart`].
    pub fn on_registry_set(&mut self, event: &schema::RegistrySetEvent) -> Vec<Alert> {
        let Some(write) = registry_autostart::autostart_write(event) else {
            return Vec::new();
        };
        if write.is_windows_servicing(self.writer_image(&event.meta)) {
            return Vec::new();
        }
        self.alert_autostart_once(&event.meta, write.deduplication_key(), |image| {
            write.alert(image)
        })
    }

    /// STARTUP-FOLDER (T1547.001), see [`crate::startup_folder`]: a file Explorer starts at
    /// every logon, written by the same writer once per window, like a registry autostart value.
    fn check_startup_folder_write(&mut self, event: &FileOpenEvent) -> Vec<Alert> {
        let Some(write) = startup_folder::startup_folder_write(event) else {
            return Vec::new();
        };
        self.alert_autostart_once(&event.meta, write.deduplication_key(), |image| {
            write.alert(image)
        })
    }

    /// TASKBAR-SHORTCUT (T1547.009), see [`crate::taskbar_shortcut`]: a pinned shortcut written
    /// by anything but Explorer, once per writer and file per window, like a Startup folder file.
    fn check_pinned_shortcut_write(&mut self, event: &FileOpenEvent) -> Vec<Alert> {
        let Some(write) = taskbar_shortcut::pinned_shortcut_write(event) else {
            return Vec::new();
        };
        if write.is_explorer_pinning(self.writer_image(&event.meta)) {
            return Vec::new();
        }
        self.alert_autostart_once(&event.meta, write.deduplication_key(), |image| {
            write.alert(image)
        })
    }

    /// POWERSHELL-PROFILE (T1546.013), see [`crate::powershell_profile`]: a profile every later
    /// PowerShell session runs, written by the same writer once per window, like a Startup
    /// folder file.
    fn check_powershell_profile_write(&mut self, event: &FileOpenEvent) -> Vec<Alert> {
        let Some(write) = powershell_profile::powershell_profile_write(event) else {
            return Vec::new();
        };
        self.alert_autostart_once(&event.meta, write.deduplication_key(), |image| {
            write.alert(image)
        })
    }

    /// The autostart alert `alert_for` builds from the writer's image, unless the writer already
    /// had one for `deduplication_key` within [`AUTOSTART_ALERT_WINDOW_NS`].
    fn alert_autostart_once(
        &mut self,
        writer: &schema::EventMeta,
        deduplication_key: String,
        alert_for: impl FnOnce(Option<&str>) -> Alert,
    ) -> Vec<Alert> {
        let alert = alert_for(self.writer_image(writer));
        let counter = self.autostart_writes.get_or_insert_with(
            (writer.pid, writer.process_generation, deduplication_key),
            SlidingCounter::default,
        );
        alert_once(
            counter,
            writer.timestamp_ns,
            AUTOSTART_ALERT_WINDOW_NS,
            alert,
        )
    }

    /// The exec-time full image of the process `writer` describes, when known.
    fn writer_image(&self, writer: &schema::EventMeta) -> Option<&str> {
        PidFact::current(&self.pid_image_path, writer.pid, writer.process_generation)
            .filter(|path| !path.is_empty())
    }

    /// To be called for every `UnitStopEvent` (the journal's report of a security unit stopping,
    /// #1127). Queues it for UNEXPLAINED-UNIT-STOP (#1085); the alert comes from
    /// [`Self::take_due_unit_stops`] once the wait is over.
    pub fn on_unit_stop(&mut self, event: &UnitStopEvent) {
        self.unit_stops.on_unit_stop(event);
    }

    /// To be called for every `FileOpenEvent` in the stream. Reports T1053.005
    /// scheduled-task creation (deduplicated, see
    /// [`TaskRegistrations::check`]) and T1055.009 or T1003.007, a write or read open of
    /// another process's memory (see [`ProcMemState::on_file_open`]), T1564.004, a write to an NTFS alternate data
    /// stream (it needs the writer's image), a write to a persistence location outside
    /// a package manager ([`Self::check_persistence_write`]), a file written in a Windows Startup
    /// folder ([`Self::check_startup_folder_write`]), a pinned shortcut
    /// ([`Self::check_pinned_shortcut_write`]), a PowerShell profile
    /// ([`Self::check_powershell_profile_write`]), and updates the history of
    /// downloader writes, consumed by [`DownloadState::check_download_then_exec`].
    pub fn on_file_open(&mut self, event: &FileOpenEvent) -> Vec<Alert> {
        self.unit_stops.advance_clock(event.meta.timestamp_ns);
        let mut alerts: Vec<Alert> = self.task_registrations.check(event).into_iter().collect();
        alerts.extend(crate::stateless::check_service_write_outside_datadir(
            event,
            |pid, generation| self.resolve_comm(pid, generation),
        ));
        if crate::credfiles::shadow_read_waits_for_exec(event, &self.pid_image_path) {
            self.shadow_reads.push(event.clone());
        } else {
            self.shadow_reads.advance_clock(event.meta.timestamp_ns);
            alerts.extend(
                self.credential_reads
                    .check(event, &self.pid_comm, &self.pid_image_path),
            );
        }
        alerts.extend(self.input_device_reads.check(event, &self.pid_image_path));
        let writer_image = PidFact::current(
            &self.pid_image_path,
            event.meta.pid,
            event.meta.process_generation,
        )
        .filter(|path| !path.is_empty());
        alerts.extend(crate::stateless::check_alternate_data_stream_write(
            event,
            writer_image,
        ));
        alerts.extend(self.impact.record_create(event, &self.pid_image_path));
        self.downloads.record_downloader_write(event);
        self.network.record_archive_open(event);
        alerts.extend(self.staging.check(event));
        alerts.extend(self.proc_mem.on_file_open(event));
        alerts.extend(self.check_persistence_write(event));
        alerts.extend(self.check_startup_folder_write(event));
        alerts.extend(self.check_pinned_shortcut_write(event));
        alerts.extend(self.check_powershell_profile_write(event));
        alerts
    }

    /// A write to a persistence location
    /// ([`check_persistence_write`](crate::stateless::check_persistence_write)), suppressed when
    /// the writer is a package manager or runs under one: dpkg unpacks `<file>.dpkg-new`
    /// itself (`/etc/skel/.bashrc`, a PAM module, a vendor unit, on every upgrade), and a
    /// maintainer script (`dpkg → sh → pam-auth-update`) writes from inside its tree. Read by
    /// image along the recorded lineage ([`Self::persistence_write_from_package_install`]),
    /// starting at the writer itself, never by `comm`. An APT hook, a command `apt-get` runs as
    /// its own child, is not exempt. A writer whose exec the rules never saw has no recorded
    /// image and is reported.
    fn check_persistence_write(&self, event: &FileOpenEvent) -> Option<Alert> {
        let alert = crate::stateless::check_persistence_write(event)?;
        if self
            .persistence_write_from_package_install((event.meta.pid, event.meta.process_generation))
        {
            return None;
        }
        // dracut assembles the image's root under `<tmp>/dracut.<id>/initramfs/`: every unit,
        // udev rule and generator of the system is copied there, and nothing is installed.
        if self.is_initramfs_staging_activity(&event.path, &event.meta) {
            return None;
        }
        Some(alert)
    }

    /// Whether `path` is inside an initramfs build's staging tree and `meta` belongs to that
    /// build's process tree (the process itself or its parent, in case the file event reaches the
    /// rules before the child's exec).
    fn is_initramfs_staging_activity(&self, path: &str, meta: &schema::EventMeta) -> bool {
        crate::stateless::is_initramfs_staging_path(path)
            && (self.in_initramfs_tree(meta.pid, meta.process_generation)
                || self.in_initramfs_tree(meta.ppid, meta.parent_process_generation))
    }

    /// T1027.010, a command line not captured whole
    /// ([`check_truncated_cmdline`](crate::stateless::check_truncated_cmdline)), unless the exec
    /// is part of an initramfs build: `dracut-install -a …` and `cp`/`touch` over a whole module
    /// list carry 80 to 110 arguments and a few KB (lab, Rocky 9.7, 2026-12-04: 5 alerts). The
    /// exec is read by image at a trusted system path and by its place in the build's process
    /// tree, never by `comm`. Stateful, like the base64 decode, because it needs that tree.
    fn check_truncated_cmdline(&self, event: &ExecEvent) -> Option<Alert> {
        let alert = crate::stateless::check_truncated_cmdline(event)?;
        let in_build = is_known_trusted(Some(event.image_path.as_str()))
            && (crate::stateless::is_initramfs_builder(event.parent_image_path.as_deref())
                || self.in_initramfs_tree(event.meta.ppid, event.meta.parent_process_generation));
        if in_build {
            return None;
        }
        Some(alert)
    }

    /// To be called for every `FileDeleteEvent` in the stream: the unlink half of the
    /// write-new-then-unlink T1486 shape (#512 part B), see
    /// [`ImpactState::check_write_new_then_unlink`], and the mark-of-the-web removal
    /// consumed by [`DownloadState::check_exec_after_motw_removal`].
    pub fn on_file_delete(&mut self, event: &FileDeleteEvent) -> Vec<Alert> {
        self.downloads.record_motw_removal(event);
        let mut alerts: Vec<Alert> = self
            .impact
            .on_file_delete(event, &self.pid_image_path)
            .into_iter()
            .collect();
        self.note_t1486(&event.meta, &mut alerts);
        alerts
    }

    /// To be called for every `FileRenameEvent` in the stream: persistence-path rename
    /// detection (deduplicated against GNU `mv`'s `RENAME_NOREPLACE` + `renameat2(0)` pair),
    /// MOTW / browser download tracking, control drop-ins, and mass-rename ransomware
    /// detection (T1486, issue #262 + #82's write-volume corroboration).
    ///
    /// A `RENAME_EXCHANGE` ([`FileRenameEvent::exchange`]) is two moves: what was at `old_path`
    /// is now at `new_path` and the other way round. The landing rules (persistence path,
    /// download mark, control drop-in) judge both, the second as the ordinary rename
    /// [`FileRenameEvent::swapped`] gives; the mass-rename counters see the one call once.
    pub fn on_file_rename(&mut self, event: &FileRenameEvent) -> Vec<Alert> {
        let mut alerts = self.on_rename_landing(event);
        if event.exchange {
            alerts.extend(self.on_rename_landing(&event.swapped()));
        }
        alerts.extend(self.impact.on_file_rename(event, &self.pid_image_path));
        self.note_t1486(&event.meta, &mut alerts);
        alerts
    }

    /// The rules of [`Self::on_file_rename`] that ask where a file landed: `new_path` is read as
    /// the destination.
    fn on_rename_landing(&mut self, event: &FileRenameEvent) -> Vec<Alert> {
        let mut alerts = Vec::new();
        if let Some(alert) = crate::stateless::check_persistence_rename(event) {
            let key = (
                event.meta.pid,
                event.meta.process_generation,
                event.old_path.clone(),
                event.new_path.clone(),
            );
            let is_dup = self
                .recent_persistence_renames
                .peek(&key)
                .is_some_and(|&prev_ns| {
                    event.meta.timestamp_ns.abs_diff(prev_ns) < PERSISTENCE_RENAME_DEDUP_NS
                });
            if !is_dup {
                self.recent_persistence_renames
                    .insert(key, event.meta.timestamp_ns);
                alerts.push(alert);
            }
        }
        self.downloads.record_motw_stream_rename(event);
        self.downloads
            .on_browser_download_rename(event, &self.pid_image_path);
        self.control_dropins.on_file_rename(event);
        alerts
    }

    /// To be called for every `FileLinkEvent` in the stream (schema v76): the stateless rules
    /// ([`crate::evaluate_file_link`], a link to a credential file, a staging link to a
    /// persistence file) and a link made into a persistence location or a system binary
    /// directory with a target an unprivileged user wrote
    /// ([`check_link_into_persistence`](crate::stateless::check_link_into_persistence)),
    /// suppressed when the creator is a package manager or runs under one, exactly as
    /// [`Self::check_persistence_write`] does for a write to the same place: dpkg and rpm make
    /// links there on every upgrade, and a maintainer script (`dpkg → sh → update-alternatives`)
    /// makes them from inside its tree.
    pub fn on_file_link(&mut self, event: &schema::FileLinkEvent) -> Vec<Alert> {
        let mut alerts = crate::stateless::evaluate_file_link(event);
        if let Some(alert) = crate::stateless::check_link_into_persistence(event)
            && !self.persistence_write_from_package_install((
                event.meta.pid,
                event.meta.process_generation,
            ))
            && !self.is_initramfs_staging_activity(&event.link_path, &event.meta)
        {
            alerts.push(alert);
        }
        alerts
    }

    /// SET-PROPERTY-DROPIN (T1562.001, agent#533), see [`crate::securitytool::ControlDropins`]:
    /// the manager's control drop-ins for listed units whose wait is over, judged, each with its
    /// own rename. `now_ns` moves the stream clock like [`Self::take_due_set_times`]'s; the sink
    /// calls this after every event.
    pub fn take_due_control_dropins(&mut self, now_ns: u64) -> Vec<(FileRenameEvent, Alert)> {
        self.control_dropins.take_due(now_ns)
    }

    /// [`Self::on_file_rename`], then every waiting control drop-in judged as if its wait were
    /// over: what the sink sees once the clock has moved on.
    #[cfg(test)]
    pub(crate) fn on_file_rename_settled(&mut self, event: &FileRenameEvent) -> Vec<Alert> {
        let mut alerts = self.on_file_rename(event);
        alerts.extend(
            self.take_due_control_dropins(u64::MAX)
                .into_iter()
                .map(|(_, alert)| alert),
        );
        alerts
    }

    /// T1070.006, from `FileSetTimeEvent`s ([`crate::evaluate_file_set_time`]), deduplicated per
    /// process on Linux (#1036): the `inode_setattr` hook reports every explicit time, and
    /// `tar x`, `cp -a`, `rsync -a` and `cpio` set one per file, so a 3000-file unpack raised
    /// about 1000 Low alerts in the lab (the rest were lost to the ring buffer). One alert per
    /// process incarnation per
    /// [`SET_TIME_ALERT_WINDOW_NS`](crate::impact_state::SET_TIME_ALERT_WINDOW_NS) says the
    /// same thing; every `touch -d` of a stomping script is its own process and still alerts. Windows events carry no
    /// trustworthy process (the minifilter's `comm` is empty), so they pass through as before.
    pub fn on_file_set_time(&mut self, event: &schema::FileSetTimeEvent) -> Vec<Alert> {
        let alerts = crate::evaluate_file_set_time(event);
        if alerts.is_empty() || !matches!(event.meta.user, schema::User::Unix { .. }) {
            return alerts;
        }
        if PidFact::current(
            &self.pid_image_path,
            event.meta.pid,
            event.meta.process_generation,
        )
        .is_none()
        {
            self.set_times.push(event.clone());
            return Vec::new();
        }
        self.set_times.advance_clock(event.meta.timestamp_ns);
        self.judge_set_time(event, alerts)
    }

    /// [`Self::on_file_set_time`], then every queued request judged as if its wait were over:
    /// what the sink sees once the clock has moved on.
    #[cfg(test)]
    pub(crate) fn on_file_set_time_settled(
        &mut self,
        event: &schema::FileSetTimeEvent,
    ) -> Vec<Alert> {
        let mut alerts = self.on_file_set_time(event);
        alerts.extend(
            self.take_due_set_times(u64::MAX)
                .into_iter()
                .map(|(_, alert)| alert),
        );
        alerts
    }

    /// The Linux T1070.006 requests whose writer's exec had time to arrive, judged, each with its
    /// own event (see [`crate::settime`]). `now_ns` is the timestamp of the event the sink just
    /// handled, whatever its kind: any event moves the clock, so a lone `touch -d` on a quiet host
    /// is judged as soon as anything else happens.
    pub fn take_due_set_times(&mut self, now_ns: u64) -> Vec<(schema::FileSetTimeEvent, Alert)> {
        self.set_times.advance_clock(now_ns);
        let mut judged = Vec::new();
        for event in self.set_times.take_due() {
            let alerts = crate::evaluate_file_set_time(&event);
            for alert in self.judge_set_time(&event, alerts) {
                judged.push((event.clone(), alert));
            }
        }
        judged
    }

    /// The shadow-file reads whose reader's exec had time to arrive, judged by CREDENTIAL-READ as
    /// if they had just been read, each with its own event (see
    /// [`crate::credfiles::shadow_read_waits_for_exec`]). `now_ns` moves the clock like
    /// [`Self::take_due_set_times`]'s. A reader whose exec still has not arrived is judged as
    /// before the wait, by its parent's image or its `comm`: the wait delays an alert, it never
    /// drops one.
    pub fn take_due_shadow_reads(&mut self, now_ns: u64) -> Vec<(FileOpenEvent, Alert)> {
        self.shadow_reads.advance_clock(now_ns);
        let mut judged = Vec::new();
        for event in self.shadow_reads.take_due() {
            if let Some(alert) =
                self.credential_reads
                    .check(&event, &self.pid_comm, &self.pid_image_path)
            {
                judged.push((event, alert));
            }
        }
        judged
    }

    /// [`Self::on_file_open`], then every waiting shadow-file read judged as if its wait were
    /// over: what the sink sees once the clock has moved on.
    #[cfg(test)]
    pub(crate) fn on_file_open_settled(&mut self, event: &FileOpenEvent) -> Vec<Alert> {
        let mut alerts = self.on_file_open(event);
        alerts.extend(
            self.take_due_shadow_reads(u64::MAX)
                .into_iter()
                .map(|(_, alert)| alert),
        );
        alerts
    }

    /// A Unix time request's `alerts`, unless the system set the time, deduplicated per process.
    fn judge_set_time(
        &mut self,
        event: &schema::FileSetTimeEvent,
        alerts: Vec<Alert>,
    ) -> Vec<Alert> {
        if self.sets_times_for_the_system(&event.meta) {
            return Vec::new();
        }
        self.impact
            .dedup_file_set_time(event, alerts, &self.pid_image_path)
    }

    /// Records `event` in [`Self::initramfs_tree`] when it belongs to an initramfs build.
    fn record_initramfs_tree(&mut self, event: &ExecEvent) {
        let meta = &event.meta;
        let builder_parent =
            crate::stateless::is_initramfs_builder(event.parent_image_path.as_deref());
        if builder_parent {
            self.initramfs_tree
                .insert(meta.ppid, meta.parent_process_generation);
        }
        // The builder's own exec (its image is the script, `/usr/sbin/mkinitramfs`): dpkg's
        // trigger runs it before any of its `cp`, whose execs can arrive after their copies.
        let builder_itself =
            crate::stateless::is_initramfs_builder(Some(event.image_path.as_str()));
        if builder_parent
            || builder_itself
            || self.in_initramfs_tree(meta.ppid, meta.parent_process_generation)
        {
            self.initramfs_tree
                .insert(meta.pid, meta.process_generation);
        } else {
            self.initramfs_tree.remove(&meta.pid);
        }
    }

    fn in_initramfs_tree(&self, pid: u32, generation: Option<u64>) -> bool {
        self.initramfs_tree
            .peek(&pid)
            .is_some_and(|&recorded| same_incarnation(recorded, generation))
    }

    /// Whether the process setting a time is a package manager's child or Debian's initramfs
    /// builder's `cp`: a dpkg upgrade that rebuilt the initramfs raised T1070.006 ×838 on Debian
    /// 12 (lab, 2026-12-03), every one from `tar`, `update-alternatives` or `cp` under dpkg, or
    /// from `mkinitramfs`' `cp -p`. Both facts are read by image, never by `comm`: the recorded
    /// lineage ([`Self::lineage_rooted_in_package_manager`], from the writer itself), and the
    /// build's process tree ([`Self::initramfs_tree`]), for the writer or its parent: a `cp`'s
    /// time request can reach the rules before its own exec (the exec-enrichment race), and its
    /// parent, the build's subshell, is then already known from an earlier sibling `cp`.
    fn sets_times_for_the_system(&self, meta: &schema::EventMeta) -> bool {
        self.lineage_rooted_in_package_manager((meta.pid, meta.process_generation))
            || self.in_initramfs_tree(meta.pid, meta.process_generation)
            || self.in_initramfs_tree(meta.ppid, meta.parent_process_generation)
    }

    /// The renames and deletions of the process incarnation `(pid, generation)` still
    /// remembered, oldest first: the damage manifest a ransomware detection carries
    /// (issue #82). Two known, different generations never mix (a recycled pid's earlier
    /// life is not this process's damage); a missing stamp keeps the pid-only behavior.
    #[must_use]
    pub fn touched_files(&self, pid: u32, generation: Option<u64>) -> Vec<Event> {
        self.impact.touched_files(pid, generation)
    }

    /// To be called for every `FileWriteEvent` in the stream. Does not produce
    /// alerts directly — tracks write volume per pid (issue #82), consumed by
    /// `check_burst_write_volume` on the next `FileRenameEvent`.
    pub fn on_file_write(&mut self, event: &FileWriteEvent) {
        self.network.record_archive_write(event);
        self.impact.record_write(event);
    }
}

/// Whether the file at `path` is the one a process named `comm` runs from. A
/// Windows path (`C:\…`, `\\server\…`) is split on `\` and compared
/// case-insensitively, as NTFS names files; the first cut split on `/` only, so
/// the leaf of a Windows path was the whole path and never matched (#442).
pub(crate) fn written_file_is(path: &str, comm: &str) -> bool {
    let windows = path.as_bytes().get(1) == Some(&b':') || path.starts_with(r"\\");
    if windows {
        path.rsplit('\\')
            .next()
            .is_some_and(|leaf| leaf.eq_ignore_ascii_case(comm))
    } else {
        path.rsplit('/').next() == Some(comm)
    }
}

/// A path the sensor actually reported, at a trusted system location. Unlike
/// [`policy::name_exclusion_applies`], an unknown path is not trusted: here trust
/// raises an alert threshold, so the absence of evidence must not buy it.
fn is_known_trusted(path: Option<&str>) -> bool {
    path.is_some_and(|p| !p.is_empty() && policy::name_exclusion_applies(Some(p)))
}

/// Whether `path` is one of [`SELF_SPAWN_BROWSER_IMAGES`] living at a trusted install
/// path. The file name decides which browser, and the trusted path is the anti-spoof:
/// a payload named `msedge.exe` at an untrusted location is not a browser here.
fn is_trusted_browser(path: Option<&str>) -> bool {
    let Some(path) = path.filter(|p| !p.is_empty()) else {
        return false;
    };
    let leaf = path.rsplit(['\\', '/']).next().unwrap_or(path);
    SELF_SPAWN_BROWSER_IMAGES
        .iter()
        .any(|&browser| leaf.eq_ignore_ascii_case(browser))
        && is_known_trusted(Some(path))
}

/// `alert`, unless `counter` already alerted within `window_ns` of `at_ns`.
fn alert_once(
    counter: &mut SlidingCounter,
    at_ns: u64,
    window_ns: u64,
    alert: Alert,
) -> Vec<Alert> {
    if counter.try_alert(at_ns, window_ns) {
        vec![alert]
    } else {
        Vec::new()
    }
}
