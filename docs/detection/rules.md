# Rule engine (`rules`)

The [`rules`](../../crates/rules/src/lib.rs) crate holds the agent's built-in detections. Each
one is a Rust function aimed at one ATT&CK technique. They come in two kinds:

- **Stateless rules**, in [`stateless/`](../../crates/rules/src/stateless/mod.rs) (one module per tactic) and a few small
  modules. A single event decides. They are pure functions of the event.
- **Stateful rules**, the methods of [`RuleState`](../../crates/rules/src/state.rs) and the
  helper modules it owns. They need a bounded history of recent events: a download followed
  by an execution, N connections to one host in a window, an authentication success after a
  run of failures.

The crate depends only on `schema`, `policy` and `store`, so it does no I/O of its own beyond
a few explicit startup seeds and one `/proc` fallback (see
[Seeding at startup](#seeding-at-startup)).

## Public contract

Callers use the dispatchers and nothing else. The individual `check_*` functions are
crate-internal; they are re-exported under `#[cfg(test)]` only, for the tests under
`src/tests/`.

| Entry point | Event | Kind |
| --- | --- | --- |
| [`evaluate_exec`](../../crates/rules/src/stateless/mod.rs) | `ExecEvent` | stateless |
| `evaluate_file_open`, `evaluate_file_delete`, `evaluate_file_set_time`, `evaluate_raw_volume_open` | file events | stateless |
| `evaluate_connect`, `evaluate_signal`, [`evaluate_rlimit`](../../crates/rules/src/securitytool.rs), `evaluate_log_cleared`, `evaluate_kerberos_delegation_failure` | as named | stateless |
| [`evaluate_amsi_content`](../../crates/rules/src/amsi.rs), [`evaluate_defender_event`](../../crates/rules/src/defender.rs), [`evaluate_ldap_search`](../../crates/rules/src/ldap.rs), [`evaluate_ntlm_auth`](../../crates/rules/src/ntlm.rs), [`evaluate_package_change`](../../crates/rules/src/inventory.rs) | Windows/inventory events | stateless |
| `RuleState::on_exec`, `on_connect`, `on_network_flow`, `on_dns_query`, `on_listen_port`, `on_socket_listen`, `on_file_open`, `on_file_delete`, `on_file_rename`, `on_file_write`, `on_file_set_time`, `on_memfd_create`, `on_auth`, `on_session`, `on_policy_denial`, `on_ldap_search`, `on_process_access`, `on_remote_thread`, `on_registry_set`, `on_file_quarantine`, `on_bits_job`, `on_unit_stop`, `on_identity_change` | as named | stateful |
| `RuleState::on_exec_signature_gated` | `ExecEvent` | stateful, waits for the signature |
| `RuleState::take_due_unit_stops`, `take_due_identity_alerts` | none (clock-driven) | deferred findings |

Every dispatcher returns `Vec<Alert>` (or nothing, for the record-only methods).
[`Alert`](../../crates/rules/src/lib.rs) carries a `&'static str` technique, a `Severity` set
where the alert is built, and a human message. The sink turns each one into a
`DetectionSource::Rule { rule_id: technique }` detection
([`DetectionSink::record_rule_alerts`](../../crates/pipeline/src/sink/mod.rs)).

Two techniques get extra handling there:

- **T1620** (memfd exec) also asks for a YARA memory scan of the process
  ([yara.md](yara.md#process-memory-scanning)).
- **T1486** (ransomware burst) carries a damage manifest. That is the process incarnation's
  recent renames and deletions, from `RuleState::touched_files`. The burst can also trigger
  the ransomware reflex when a canary touch by the same process corroborates it.

## How the agent calls it

```mermaid
sequenceDiagram
    participant S as Sensor thread
    participant D as DetectionSink
    participant R as rules (stateless)
    participant RS as Mutex<RuleState>
    participant W as enrichment worker
    S->>D: on_event(Exec)
    D->>R: evaluate_exec(&e)
    R-->>D: Vec<Alert>
    D->>RS: lock().on_exec(&e)
    RS-->>D: Vec<Alert>
    D->>RS: lock().take_due_identity_alerts()
    D->>RS: lock().on_exec_signature_gated(&e)
    RS-->>D: Option<SignatureGatedAlert>
    D->>W: enqueue(event, gated)
    W->>W: enrich (hash, signature)
    W->>D: gated.resolve(signature) → Option<Alert>
```

`RuleState` sits behind one `Mutex` in the sink. The `EventSink` trait only gives `&self` and
must be `Send + Sync`. On Linux almost all events arrive on one thread, so the lock is
uncontended. The DNS uprobe, conntrack and log-source threads take it too. **Never hold the
lock while calling `record_rule_alerts`**: that path takes it again (for the damage manifest).
Stateful steps go through `DetectionSink::rule_alerts(event, |state| state.on_x(e))`, which
evaluates under the lock, drops the guard, then records, so the sink no longer writes the hazard.

## `RuleState` internals

[`RuleState`](../../crates/rules/src/state.rs) is one struct with one field per stateful
concern. Each field is a [`store::BoundedMap`](../../crates/store/src/bounded.rs) or a small
dedicated type. The struct's field docs say which rule reads each table. A family that has been
split out keeps its tables in its own type, held by `RuleState` as one field: the network rules
(`beacon`, `beacon_flow_dedup`, `scan_*`, `egress_*`, `dns_class`, `archive_*`, `staged_archives`)
live in [`NetworkState`](../../crates/rules/src/network_state.rs), and the file-impact rules
(`ransomware_*`, `recent_creates`, `pending_unlinks`, `write_volume`, `rename_count`,
`touched_files`, `set_time_alerted`) in [`ImpactState`](../../crates/rules/src/impact_state.rs),
the authentication rules (`auth_failures`, `logon_baseline`, `odd_hours`, `rdp_success`,
`sudo_success`, `session_hijack`) in [`AuthState`](../../crates/rules/src/auth_state.rs), and
SETUID-ROOT-REQUEST's deferred judgement (`pending_identity`, `exec_history`,
`setuid_root_alerted`) in `IdentityRequests` ([`privesc.rs`](../../crates/rules/src/privesc.rs)),
the download-to-execution joins (`recent_writes`, `recent_quarantines`,
`recent_bits_downloads`, `recent_motw_removals`) in
[`DownloadState`](../../crates/rules/src/download_state.rs), the T1620 memfd-exec
correlation (`recent_memfd_creates`, `pending_proc_fd_exec`) in
[`MemfdState`](../../crates/rules/src/memfd_state.rs), LISTENER-DRIFT and
POLICY-DENIAL-DRIFT (`known_listeners`, `known_policy_denials`, `policy_denial_budgets`) in
[`DriftState`](../../crates/rules/src/drift_state.rs), and the file-open readers in their rule's
module: STAGING-DIR's reads and creates in
[`StagingState`](../../crates/rules/src/staging.rs), CREDENTIAL-READ's alert windows in
[`CredentialReads`](../../crates/rules/src/credfiles.rs), INPUT-DEVICE-READ's in
[`InputDeviceReads`](../../crates/rules/src/input_capture.rs), and the T1053.005 registration dedup
in [`TaskRegistrations`](../../crates/rules/src/task_registration.rs). The main families:

| Family | Fields (examples) | Key | Feeds |
| --- | --- | --- | --- |
| Process facts | `pid_comm`, `pid_image_path`, `exec_history`, `exec_lineage` | pid ([`PidFact`](../../crates/rules/src/state.rs) carries the generation) | parent-name checks (T1059), rename exclusions, SETUID-ROOT-REQUEST |
| Download provenance | `recent_writes`, `recent_quarantines`, `recent_bits_downloads`, `recent_motw_removals` | case-folded path | T1105, T1204.002, T1197, T1553.005 |
| Sliding counters | `self_spawn`, `beacon`, `auth_failures`, `ransomware_rename`, `credential_reads`, `input_device_reads`, `lsass_access` | rule-specific | threshold-in-window rules |
| Distinct sets | `scan_vertical`, `scan_spread`, `ssh_fanout`, `security_discovery`, `service_stop` | pid or lineage | N distinct things in a window |
| Exfiltration chain | `archive_writers`, `staged_archives`, `archive_readers`, `egress_flow_last`, `egress_volume`, `dns_class`, `staging` | pid / path / (comm, addr) | ARCHIVE-EXFIL, EGRESS-VOLUME, EGRESS-DOMAIN, STAGING-DIR |
| First-seen shapes | `known_listeners`, `known_policy_denials`, `logon_baseline` | shape tuple | LISTENER-DRIFT, POLICY-DENIAL-DRIFT, FIRST-SEEN-LOGON |
| Joins | `rdp_success`, `sudo_success`, `session_hijack`, `unit_stops`, `pending_identity` | per module | failure-then-success, deferred judgements |

### Calibration lives in `exclusions.rs`

Thresholds, windows, process lists and false-positive exclusions are constants in
[`exclusions.rs`](../../crates/rules/src/exclusions.rs), not in the rule bodies. Examples:
`DOWNLOAD_EXEC_WINDOW_NS` (60 s), `BEACON_THRESHOLD`/`BEACON_WINDOW_NS` (3 in 60 s),
`SELF_SPAWN_THRESHOLD` (3). Each exclusion entry is data with provenance. It records why it
exists: the false positive it removes and the lab scenario that produced it. Do not trim it as
noise.

**Name-keyed exclusions are gated on the image path.** An entry such as "`svchost.exe` may do
X" applies only when the process's image is under a trusted system location
([`policy::name_exclusion_applies`](../../crates/policy/src/lib.rs)). A copy of a trusted name
running from `%TEMP%` or `/tmp` does not inherit the exclusion. An unknown image path keeps
the exclusion, because a sensor limitation is not evidence of masquerade.

### Linux package-management false positives

Installing a package is routine administration, and four of its steps look like attacker
behaviour to a single-event rule. All four exclusions below are keyed on the **image path**,
never on `comm`, and were found by the no-false-kills corpus (`benign-apt-update`,
`benign-apt-install`, debian12, 2026-11-30):

- **`dpkg-preconfigure` reading `/etc/shadow` (T1003.008).** `apt-get` runs `debconf` through
  `dpkg-preconfigure` on every install; debconf's `Debconf::Config::load` calls `getpwuid($>)`
  to find the per-user `~/.debconfrc`, and Perl's `getpwuid`, run as root, fills the password
  field from `/etc/shadow` through `getspnam` (the nsswitch.conf → passwd → shadow sequence seen
  under `strace`). It is a user-database lookup, not authentication, so it is a *separate* reader
  set (`PACKAGE_CONFIG_TOOLS` in [`credfiles.rs`](../../crates/rules/src/credfiles.rs)) rather
  than an entry in the authentication stack (`AUTH_STACK`): lumping a tool that authenticates
  nobody into "the auth stack" would misname it. The tool is a `#!`-interpreter script, so the
  kernel records the script path (`/usr/sbin/dpkg-preconfigure`) as the image and `comm` as the
  spoofable script name; the exclusion therefore keys on the image basename at a trusted system
  path ([`policy::name_exclusion_applies`](../../crates/policy/src/lib.rs)) **only**, with no
  `comm` fallback. A renamed interpreter, a copy under `/tmp`, or an unknown image is not
  excluded and still raises T1003.008 — the `proc-name-spoof` and `openat2-open` scenarios prove
  it.
- **`apt-get` deleting `/var/log/apt/eipp.log.xz` (T1070.002).** The log-clear rule flags a
  delete under `/var/log/`, whose real target is an intruder wiping the shared auth/system logs.
  A delete inside an application's *own* log subtree (`APPLICATION_LOG_DIRS` in
  [`indicator_removal.rs`](../../crates/rules/src/stateless/indicator_removal.rs), currently
  `/var/log/apt/`) is housekeeping. The shared forensic logs (`auth.log`, `syslog`, `secure`,
  the wtmp/btmp/lastlog family) sit directly under `/var/log/`, never in an application subtree,
  so clearing them is still detected and an attacker cannot evade by moving a real log there
  (the `log-clear` scenario still fires).
- **`base64 -d` under an apt key verification (T1059.004).** APT decodes its signing keys with
  `base64 -d` on every `apt-get update`/`install` — 36 children per run, in the tree `apt-get →
  /usr/lib/apt/methods/gpgv → /usr/bin/apt-key → base64 -d` (lab, debian12, 2026-12-01). The
  base64-decode rule ([`check_base64_decode`](../../crates/rules/src/stateless/execution.rs)) is
  a pure cmdline-substring heuristic (`base64` + a decode flag), and apt's `base64 -d` is
  byte-for-byte the attacker's — the only separator is the **process lineage**. So this rule is
  the one stateless exec rule that runs from [`RuleState::on_exec`](../../crates/rules/src/state.rs)
  rather than `evaluate_exec`: it keeps the alert only when the process's lineage is *not* an apt
  one. Lineage is read by **image** at a trusted system path (`apt`/`apt-get`/`dpkg`, the
  `apt-key` helper, or a back end under `/usr/lib/apt/methods/` —
  [`image_is_package_manager`](../../crates/rules/src/stateless/execution.rs), gated by
  [`policy::name_exclusion_applies`](../../crates/policy/src/lib.rs)), from two sources: the
  **direct parent's live image** (`ExecEvent::parent_image_path`, the sensor's `/proc/<ppid>/exe`
  read, which is what identifies `apt-key` — under the burst its 36 exec events are all dropped
  by the ring buffer, so the recorded lineage never sees them), and the **recorded ancestry
  walk** (one-shot `sh -c` wrappers collapsed) for a deeper ancestor whose exec did survive (a
  `dpkg → <maintainer-script shell> → base64` install path). Keying on the image, not `comm`,
  makes it anti-spoof: a `prctl(PR_SET_NAME, "dpkg")`, a renamed copy under `/tmp`, or an unknown
  parent image does not grant the suppression, and an attacker cannot forge their parent's
  `/proc/<pid>/exe`. With root, though, a command can be a child of a genuine `apt-get`: an APT
  hook (next item) is exactly that, and this gate still exempts its `base64 -d`. The `encoded-stager`
  and `argv` scenarios (a `base64 … | sh` and an `sh -c '… | base64 -d'` from a scenario shell)
  keep firing T1059.004, because their parent is a shell, never an apt process. The
  complementary, non-deterministic signal stays the ML model's (`threat-model.md`); demoting this
  heuristic to belief-evidence is the roadmap's longer-term path.
- **A persistence write by a package install.** dpkg writes `<file>.dpkg-new` for every
  configuration file a package ships (`/etc/skel/.bashrc`, a PAM module, a vendor unit, a cron
  job, a file of `/etc/apt/apt.conf.d/`), and its maintainer scripts write from inside its tree
  (`dpkg → sh <postinst> → cp`). [`RuleState::check_persistence_write`](../../crates/rules/src/state.rs)
  drops the alert when the nearest package manager on the writer's recorded lineage, read by
  image at a trusted system path and the writer itself included, installs packages and runs
  only their code. Three kinds do not qualify, at any depth (audit, 2026-12-15):
  - an APT front end (`apt`, `apt-get`, `aptitude`:
    [`policy::image_is_apt_front_end`](../../crates/policy/src/lib.rs)). It runs the commands
    APT's configuration names (`DPkg::Pre-Invoke`, `DPkg::Post-Invoke`,
    `APT::Update::Pre-Invoke`, from `/etc/apt/apt.conf.d/`, `APT_CONFIG` or `-o`) as its own
    children, through `sh -c`, and its own configuration-directed writes are the caller's too.
    A package's writes come through dpkg, which the front end runs, so their walk meets dpkg
    first: `apt-get → dpkg → <postinst shell> → cp` stays silent;
  - an APT method (`/usr/lib/apt/methods/`, [`policy::image_is_apt_method`](../../crates/policy/src/lib.rs)):
    it fetches and verifies, and nothing it runs is package code;
  - a dpkg, rpm or pacman given a command or hook file on its command line (dpkg
    `--pre-invoke`, `--post-invoke`, `--status-logger`; rpm `--eval`, `--define`,
    `--predefine`, `--macros`, `--load`, `--rcfile`, `--pipe`, `-E`, `-D`, including grouped
    short flags such as `-vE` or `-qE`; pacman `--hookdir` including `getopt_long` prefixes
    `--hook`..`--hookdir`, and `--config`:
    [`policy::argv_names_package_manager_hook`](../../crates/policy/src/lib.rs)), recorded at its
    exec. A hook that reaches dpkg, rpm or pacman this way, from an APT hook or a shell, is the
    caller's. Note that container or `mock`-style `rpm -ivh --define …` installs also trigger
    this check and are no longer exempt when writing package files to persistence paths. A dnf,
    dnf5 or yum told where its plugins are (`--setopt=pluginpath=DIR`, `--setopt=pluginconfpath=DIR`,
    any spelling of the name or the two-argument form, a directory that is not one of the
    distribution's own) is in the same class; a `-c`/`--config` file is not, build tools pass
    their own ([`policy::package_manager_plugin_locations`](../../crates/policy/src/lib.rs)).
  - Only genuine distribution OS package installers (`dpkg`, `rpm`, `dnf`, `yum`, `zypper`,
    `pacman`, `apk`) living directly under `/usr/bin/`, `/usr/sbin/`, `/bin/` or `/sbin/`
    ([`policy::image_is_os_package_installer`](../../crates/policy/src/lib.rs)) qualify for
    the persistence-write exemption: binaries placed under `/usr/local/`, `/opt/` or
    `/usr/share/`, as well as language/third-party managers (`pip*`, `npm`, `snap*`), are not
    exempt.

  The declarations of those hooks are watched as well, see
  [Linux persistence locations](#linux-persistence-locations): APT's configuration, dpkg's
  `dpkg.cfg(.d)` / `~/.dpkg.cfg` and rpm's macro files. rpm-based managers (dnf, yum, zypper)
  run scriptlets in their own process tree, with no dpkg-like boundary to tell a scriptlet from
  a plugin's command, so they keep the exemption; their plugin hooks (`/etc/dnf/plugins/`,
  `dnf --setopt=pluginpath=…`, the `post-transaction-actions` plugin) are neither watched nor
  separated, which is open. Under apt-get, `dpkg-preconfigure`'s package configuration scripts
  are no longer exempt either; no real one is known to write a persistence location. The
  `apt-hook-persistence` scenario runs the APT hook shape; `benign-apt-install` is the package
  shape that must stay silent.

### Linux persistence locations

A write-intent open or a rename into a known persistence location raises the location's
technique (`PERSISTENCE_PATH_PATTERNS` in
[`persistence.rs`](../../crates/rules/src/stateless/persistence.rs)), subject to the
package-install gate above. The path is read lexically first ([`lexical_path.rs`](../../crates/rules/src/lexical_path.rs)):
`.`, `..` and repeated `/` resolved, and a `/proc/<pid>/root` link (also `self`, `thread-self`,
`task/<tid>`) read as `/` where it is met, before any later `..`, so
`/proc/self/root/../etc/cron.d/x` is `/etc/cron.d/x`. A path that continues below a link whose
target the rules cannot know, a working directory (`/proc/<pid>/cwd/`) or a descriptor
(`/proc/<pid>/fd/<n>/`, `/dev/fd/<n>/`), is relative to an unknown directory: there the
patterns are searched anywhere in it, as for any pattern before anchoring. A symlink is not
followed. A relative path, left only when
the working directory was not resolved, is read from `/` when it climbs above its own start
(`../../etc/cron.d/x`, `a/../../etc/cron.d/x`) or names a `.profile`, and stays relative
otherwise, so `etc/cron.d/sample` in a build tree matches nothing. A location under `/etc/` or
`/var/` must start the path (or follow macOS's `/private` or `/System/Volumes/Data/private`): the same segments inside a build or
staging tree (`debian/pkg/etc/cron.d/x`, a `DESTDIR`, a debootstrap target) are not that place,
and a write there is not reported. Such a pattern still extends past its end, on purpose
(`/etc/ld.so.conf` covers `ld.so.conf.d/`, `/etc/crontab` its `.dpkg-new`); the other patterns
(`.bashrc`, `/lib/systemd/system/`, `/init.d/`) name a place wherever it is and match anywhere.
A host process writing into a container's root filesystem through its overlay directory is no
longer reported by this rule (audit, 2026-12-15); through `/proc/<pid>/root/` it still is. A rename is
taken for an in-place save, and not reported, only when both sides have the same normalized
directory and neither went through a `/proc/<pid>/root` link or a `..` segment: moving a file
staged in a chroot (`/proc/<pid>/root/etc/cron.d/x` → `/etc/cron.d/x`) or traversing a
symlink with `..` (`/etc/cron.d/link/../evil` → `/etc/cron.d/job`) is reported. Write-intent
opens (such as `O_TMPFILE`) or renames targeting a watched directory directly without a
trailing slash (`/etc/cron.d`, `/etc/systemd/system`) are matched by also testing `path + "/"`.
The cron family (T1053.003) is
every place a cron daemon reads a job from: `/etc/cron.d/`, `/etc/crontab`, the run-parts
directories `/etc/cron.{hourly,daily,weekly,monthly,yearly}/`, the user crontabs under
`/var/spool/cron/`, fcron's `/etc/fcrontab` and `/var/spool/fcron/`, and `/etc/anacrontab`, anacron's table, which RHEL's cronie-anacron (from
`/etc/cron.hourly/0anacron`) and Debian's anacron package (from `/etc/cron.d/anacron` and
`anacron.timer`) run as root (audit, 2026-12-15: no entry until then). `/var/spool/anacron/`
holds timestamps, not jobs, and is not watched. APT's configuration, `/etc/apt/apt.conf` and, by
the same substring, every file of `/etc/apt/apt.conf.d/`, is T1546.016 (Installer Packages,
where Elastic's Linux persistence primer files APT hooks): a hook declared there runs as root at
every `apt`/`apt-get` run, including the unattended ones `apt-daily.timer` starts. A hook given
with `-o` or in a file `APT_CONFIG` names writes nothing there; its own writes are what the gate
above no longer exempts. An administrator's own file there (a proxy setting) is reported, like an
edit of `/etc/sudoers`. The same holds for dpkg's own configuration, `/etc/dpkg/dpkg.cfg`,
`dpkg.cfg.d/` and `~/.dpkg.cfg`, where a `post-invoke` line runs a command as dpkg's child at
every run, for rpm's macro and rc files (`/etc/rpm/macros*`, `/usr/lib/rpm/macros.d/`,
`~/.rpmmacros`, `~/.config/rpm/macros`, `/etc/rpmrc`, `/usr/lib/rpm/rpmrc`, `~/.rpmrc`),
where a `%(…)` macro runs a shell command whenever rpm, or dnf through librpm, expands it,
and for pacman's hook directories (`/etc/pacman.d/hooks/`, `/usr/share/libalpm/hooks/`): all
are T1546.016.

#### dnf, dnf5 and yum plugins (T1546.016)

A plugin runs inside the package manager, as root, on every transaction, the unattended ones
(`dnf-makecache.timer`, `dnf-automatic`) included, and the commands of `post-transaction-actions`
(dnf, `.action` files) and of dnf5's `actions` plugin (`actions.d/`) run as its children. Three
things are read:

- **The files.** Plugin configuration: `/etc/dnf/plugins/` (which holds
  `post-transaction-actions.conf` and `post-transaction-actions.d/`), `/etc/dnf/libdnf5-plugins/`,
  `/etc/yum/pluginconf.d/` and `/etc/yum/post-actions/`. The main files, which carry `pluginpath`,
  `pluginconfpath` and `plugins`: `/etc/dnf/dnf.conf`, `/etc/dnf/libdnf5.conf.d/` and
  `/etc/yum.conf`. The code a plugin directory loads: `…/dnf-plugins/` (Python modules),
  `…/yum-plugins/`, `…/libdnf5/plugins/` and `…/dnf5/plugins/` (dnf5's shared objects). The
  `/etc/` entries start at the root (a build or image tree with the same segments is not the
  place); the code directories match wherever they are, like `/udev/rules.d/`. Renaming a file
  into one, or making a link there to a file in a staging or home directory
  ([links](#links-and-rename-exchanges)), is judged like a write. An administrator's own edit of
  `dnf.conf` (a mirror or proxy option) is reported, like one of `/etc/apt/apt.conf`.
- **The command line**: [`check_package_manager_plugin_location`](../../crates/rules/src/stateless/persistence.rs),
  an exec rule. A dnf, dnf5 or yum (the exec image, or the script a Python interpreter is given:
  `/usr/bin/dnf-3` has `python3` as its image) run with `--setopt=pluginpath=DIR` or
  `--setopt=pluginconfpath=DIR`, in either spelling, with a `main.` or repository prefix, a
  case-folded name or a list, is T1546.016. **High** when a directory is one an unprivileged
  user writes (`/tmp`, `/var/tmp`, `/dev/shm`, `/home`, `/root`) or relative; **Medium** for any
  other that is not the distribution's own (`/etc/dnf/plugins`, `/etc/dnf/libdnf5-plugins`,
  `/etc/yum/pluginconf.d`, `/usr/lib/yum-plugins`, `/usr/lib64/libdnf5/plugins`, dnf5's command
  plugins in `/usr/lib/dnf5/plugins` and `/usr/lib64/dnf5/plugins`, the
  `dnf-plugins` directory of a Python 3 tree), which, like an empty value, is not reported. A
  `-c FILE` or `--config FILE` in a staging or home directory is High too: the file can set the
  same options, and its content is not visible, so it is judged by where it is. Whoever runs it.
- **The package-install gate**: a dnf, dnf5 or yum run that way is not a package install, so what
  runs under it is no longer exempt ([above](#linux-persistence-locations)).

Limits. dnf runs rpm's code in its own process, so a package scriptlet and a plugin's action
are both children of `dnf`, and the writes of either are exempt by lineage while the command is a
plain `dnf` (pinned by `a_dnf_transaction_writing_a_plugin_file_is_silent_because_librpm_runs_in_dnf`):
a malicious package installs through the same path as a package, as for rpm and dpkg above, and
only the plugin files and the command line are watched. `pluginpath` set in a configuration file
is seen only as the write to that file; one set by an environment variable or a library call
(`libdnf` from a script) is not seen. `/etc/dnf/dnf5-plugins/` and dnf-automatic's
`automatic.conf`, whose emitters run a command, are not watched. A plugin loaded from a path in
`/opt` that a package manager under `/usr/local/bin` reads is outside the image gate's trusted
directories. Not run in the lab: rules and tests only, no Fedora or Rocky run.

A write-intent open or a rename whose path fills the Linux eBPF 255-byte path buffer
(`MAX_PATH_LEN - 1`) with repetitive padding segments (`/./`, `//`, `/..`, `/proc/`, at least 8
sequences and at least 32 bytes of lexical shrinkage) raises **T1036** (`Severity::High`),
closing padding-truncation evasion (`is_padded_truncated_path` in
[`persistence.rs`](../../crates/rules/src/stateless/persistence.rs)) without false-positiving on
legitimate deep paths.

### Links and rename exchanges

Two ways around a path rule, both on Linux (schema v76).

**A link names the file under another path.** An `open` of `/tmp/x` reports `/tmp/x`, never the
`/etc/shadow` it points at, and the sensor drops a read under `/tmp`, `/var/tmp` and `/dev/shm`
before it reaches a ring, so CREDENTIAL-READ cannot see a read through a link. A write through a link
lands on a persistence file or a binary the persistence rule never saw named. The one event that holds
both ends is the link's creation, so the sensor reports `symlink(2)`, `symlinkat(2)`, `link(2)` and
`linkat(2)` as a [`FileLinkEvent`](../../crates/schema/src/file.rs) and three rules read it
([`stateless/links.rs`](../../crates/rules/src/stateless/links.rs)). The target is read lexically, like a
persistence path: a relative symlink target is joined to the link's own directory, as the kernel does,
and never to the creator's working directory. The alert shows the target folded (`/tmp/../etc/shadow`
is `/etc/shadow`) and, when that differs, the target as it was written (`(written as ../etc/shadow)`).

| Rule | Raised when | Technique, severity |
| --- | --- | --- |
| Link to a credential file | the target is a file CREDENTIAL-READ classifies. A shadow file always; any other credential file (SSH key, cloud or registry credentials, browser store) only when the link is in a staging (`/tmp`, `/var/tmp`, `/dev/shm`) or web (`/var/www`, `/srv`) directory, or its creator's image is outside the system directories | the credential's own (T1003.008, T1552.004, T1552.001, T1555, T1539); High in a staging or web directory, Medium elsewhere |
| Staging link to a persistence file | a link in a staging directory points at a persistence location (cron, a unit, a shell profile, `authorized_keys`, `ld.so.preload`). Not a system binary directory, which every virtualenv links to | the location's technique, Medium (the file is not changed yet) |
| Persistence path or binary that links to a user's file | the new name is a persistence location or a system binary directory and the target is in a staging directory, or in a home directory while the link is not (a dotfile manager's `~/.bashrc` → `~/dotfiles/bashrc` is not reported) | the location's technique (T1554 for `/usr/bin`, `/usr/sbin`, `/bin`, `/sbin`), High; suppressed under a package manager's lineage, like a write to the same place |

What stays quiet on purpose: `systemctl enable` (a link to a unit under `/usr/lib/systemd/system`),
`update-alternatives` (a link into `/etc/alternatives`), a package's own links, the account tools'
backup of a shadow file (`/etc/shadow-`, a name of the same kind) and a link to a system binary from
`/tmp`. A link whose absolute path the sensor could not resolve is not guessed at. Not caught: a link to a
credential file made by a system binary outside a staging or web directory (the shadow file excepted), a
link whose target is itself a link (nothing is followed), a hard link to a relative path the sensor
could not anchor, `linkat` of an `O_TMPFILE` descriptor (no special handling), and a link made before
the agent started. The correlator's network-to-persistence chain does not count a link.

**A `RENAME_EXCHANGE` moves both ways.** `renameat2(2)` with that flag swaps the two paths atomically,
so the content that was at `old_path` is at `new_path` and the other way round. A rule that reads
`new_path` as where the file landed sees one of the two moves. `FileRenameEvent::exchange` carries the
flag, and `RuleState::on_file_rename` judges the landing rules (persistence path, download mark,
control drop-in) on the event and on `FileRenameEvent::swapped`, the second move as the ordinary rename
it amounts to: a payload swapped over `/etc/cron.d/job` raises the persistence alert whichever path the
caller put first (before, only the order that put the cron path second did, and never the exchange
whose cron path was first). The mass-rename counters (T1486) take the call once, the sink's
protected-resource guard names an exchange as one, and the correlator's network-to-persistence chain
reads both paths of an exchange.

### Linux account-service false positive

- **`accounts-daemon` reading `/etc/shadow` (T1003.008).** accountsservice reloads its user
  list from `/etc/shadow`, `/etc/passwd` and `/var/log/wtmp` about ten seconds after a login
  session opens or closes (traced with `strace` on fedora41, 2026-12-03), so an ordinary login
  raised an alert. It describes accounts and authenticates nobody, so it has its own reader set
  (`ACCOUNT_SERVICES` in [`credfiles.rs`](../../crates/rules/src/credfiles.rs)), keyed like
  `PACKAGE_CONFIG_TOOLS` on the image basename at a trusted system path, with no `comm`
  fallback. The daemon usually predates the agent: its image comes from the start-up seed of
  running processes. If that link cannot be read (binary replaced by an upgrade), it alerts.

- **`systemd-userwork` reading `/etc/shadow` (T1003.008).** It is a worker of
  `systemd-userdbd` and answers user lookups for other processes. A root client gets the
  privileged part of the record, password hash included, so the worker opens `/etc/shadow`.
  On Fedora 43 (lab, 2026-12-17), every `sudo` invocation triggered this read. It is therefore
  excluded in `USERDB_WORKER_PATHS` ([`credfiles.rs`](../../crates/rules/src/credfiles.rs))
  strictly by exact installed path (`/usr/lib/systemd/systemd-userwork` or
  `/lib/systemd/systemd-userwork`), rejecting `..` components, `/usr/local/`, `/opt/`, and any
  `comm` fallback (fail-closed if the image is unknown).
- **Known limitation (reopened #480).** Run as root, `userdbctl user root --output=json`
  returns `hashedPassword` through `systemd-userwork` without opening `/etc/shadow` itself.
  Telling `systemd-logind`/`sudo` apart from an interactive `userdbctl` client requires peer
  identification on the userdb socket, which the sensor does not capture today.

### Linux keylogging: who may open an input device

- **INPUT-DEVICE-READ (T1056.001).** A read open of `/dev/input/event<N>` alerts unless the
  reader is in the input stack (`INPUT_STACK` in
  [`input_capture.rs`](../../crates/rules/src/input_capture.rs)): `systemd-logind` and
  `elogind`, which open the node and hand it to a compositor, the X server, udev, and the
  daemons that act on keys (`acpid`, `thd`, `gpm`, `brltty`). Keyed like `AUTH_STACK`: the
  image basename at a trusted system path, the `comm` only when no image is known.
- **A choice, not a measurement.** The lab machines are headless, so no desktop capture of
  the openers exists. A desktop daemon missing from the list alerts once per process per five
  minutes. An administrator's `evtest` or `libinput debug-events` alerts too, which is why the
  alert is Medium.
- **Not seen.** An open through a `/dev/input/by-id/` or `by-path/` link: the sensor reports
  the path as spelled, and its filter passes only the `event<N>` form.

### Incarnation-aware facts

The process-fact tables store [`PidFact`](../../crates/rules/src/state.rs) values: the fact and
the `process_generation` it was recorded for. `PidFact::current` misses when both generations
are known and differ, so a recycled pid never inherits its predecessor's name or image. See
[Process incarnations](README.md#process-incarnations).

`RuleState::resolve_comm` looks up a parent's name in this order: the cache, then a live
`/proc/<ppid>/comm` read. The fallback covers processes that forked after startup and never
exec'd, such as a web server's respawned workers. Without it, a shell spawned by such a worker
would not be recognised as a web-server child.

`IdentityRequests::image_as_of(pid, generation, t)` answers "which image did this pid run at time
*t*", from the last few execs per pid (`exec_history`). SETUID-ROOT-REQUEST needs it, because
an identity change can be judged after the process exec'd again.

### Sliding windows

[`sliding.rs`](../../crates/rules/src/sliding.rs) has the shared window types:

- `SlidingCounter` is a true sliding window. `record(ts, window)` drops timestamps older than
  the window, pushes the new one and returns the in-window count. `try_alert(ts, window)`
  allows one alert per window. A reset-bucket scheme would lose events that straddle a bucket
  boundary (spawns at 0 s, 29 s and 31 s never reach 3-in-30 s), which is why it is not used.
  Each key keeps at most 256 timestamps: enough to prove the threshold, not to archive a
  burst.
- `FlowPortDedup` is for poll-based sources (conntrack). A live flow is reported on every poll,
  so one long SSH session would otherwise count as many connections. The local port identifies
  one flow for its lifetime, so a port counts once per window.
- `SlidingSum` sums a value (bytes written) over a window, in coalesced time slots. The
  ransomware write-volume signal uses it.
- `SlidingDistinct<T>` counts distinct values (ports, destinations, commands) in a window.

All windows run on **event time** (`meta.timestamp_ns`), never on the wall clock. That makes
the rules deterministic under replay and in tests.

### First-seen shapes

LISTENER-DRIFT and POLICY-DENIAL-DRIFT alert on a *new shape*, not on volume:

- **Listeners** are keyed on `(local_addr, local_port, protocol)`. The protocol is part of the
  key because a UDP and a TCP listener on the same port are different services. The two
  wildcard addresses, `0.0.0.0` and `::`, are one address in the key: a program that listens
  on every interface is one service even when the stack answers with an IPv4 and an IPv6
  socket (`ncat`, and any server on a host with `bindv6only=0`), so it raises one alert, and a
  baseline that holds one of the two covers the other. A specific address stays apart:
  `127.0.0.1:p` and `0.0.0.0:p` are different exposures.
  `RuleState::seed_listen_ports` fills the baseline from one startup snapshot. Otherwise every
  service already listening when the agent starts would look like a planted backdoor on the
  first poll.
  Two sources feed it: the socket-table poll every ten seconds (`ListenPort`), and on Linux the
  `listen(2)` call itself (`SocketListen`), which is what catches a listener that takes one
  connection and exits before the next poll. They share the key, so a listener raises one alert
  whichever saw it first. Only a `listen` whose address the probe resolved is judged.
  Four ports are not judged when the Windows service host opens them (UDP 1900, TCP 5040,
  UDP 5050, TCP 7680): SSDP Discovery, Connected Devices Platform and Delivery Optimization
  start after the agent took its baseline, so they looked like new listeners on every boot. The owner must be the system
  `svchost.exe` by its image when the agent knows it, by its name otherwise.
- **Policy denials** are keyed per mechanism. SELinux keys on
  `(scontext, tcontext, class, normalised permissions)`; the permission set is sorted and
  deduplicated by `normalized_permissions`. AppLocker and WDAC events carry no object context,
  so they key on the file (lowercased) and the collection or loading process instead. Keyed
  like SELinux, they would collapse to a handful of classes and only the first blocked binary
  would ever alert. There is no startup baseline, because past denials cannot be enumerated.
  Alerts are budgeted per subject type (`POLICY_DENIAL_ALERT_CAP` per window,
  `POLICY_DENIAL_SUBJECT_CAP` subjects), so one noisy domain cannot spend another's budget.
  A shed shape is not remembered and can alert again in a later window. Sheds and evictions
  are counted and logged once per rise.

### Deferred findings

Some judgements need events that may arrive after the one that triggers them:

- **Identity changes to uid 0** (SETUID-ROOT-REQUEST, [`privesc.rs`](../../crates/rules/src/privesc.rs))
  wait in `pending_identity` until an exec or identity event moves the stream clock past them.
  Only then is the process's image as of that time known. The sink drains them with
  `take_due_identity_alerts` after every exec.
- **Security-unit stops** (UNEXPLAINED-UNIT-STOP, [`unitstop.rs`](../../crates/rules/src/unitstop.rs))
  are held until the clock passes a grace window. During that window an exec that explains
  the stop (`systemctl stop` by an administrator, a package upgrade) cancels it. Drained with
  `take_due_unit_stops`.

### Seeding at startup

These are called once, before the sensors start
([`RuleState`](../../crates/rules/src/state.rs)):

| Method | Fills | Why |
| --- | --- | --- |
| `seed_processes` (Linux, fed by the agent binary from `/proc`) / `seed_pid_comm` (Windows) | `pid_comm`, `pid_image_path` | services started before the agent (nginx at boot) must be known as parents |
| `seed_listen_ports` | `known_listeners` | existing listeners are the baseline |
| `seed_ld_trust_from_system` | extra trusted library dirs from `/etc/ld.so.conf` (`include`s followed) | `LD_PRELOAD` of an `ldconfig`-registered vendor directory is not a hijack (T1574.006) |
| `seed_own_pid` | `own_pid` | the Event Log sensor's own `wevtutil`/`auditpol` children are excluded narrowly, still requiring a trusted image path |

Every seed is best effort. A missing file or an unreadable `/proc` entry only means the rule
judges against its built-in baseline.

## Linux browser downloads (T1204.002)

Linux browsers leave no usable xattr mark, so `on_file_rename` marks the finished download
instead ([`on_browser_download_rename`](../../crates/rules/src/download_state.rs), #221). A
`FileRename` marks `new_path` when `old_path` ends in `.crdownload`, `.opdownload` (Opera) or `.part`, `new_path`
does not, and the event's `executable_path` is a browser image
([`is_browser_download_image`](../../crates/rules/src/exclusions.rs): the exact list
`BROWSER_DOWNLOAD_IMAGES`, or the Firefox family by shape). The mark is the one a
`FileQuarantine` records (agent = the image's file name, no origin URL), so
`check_quarantined_exec` joins a later exec of that path inside the same window and the
same signature gate applies.

- The key is the image, not `comm`: the rename runs on a thread-pool worker (`ThreadPoolForeg`
  in Chromium, `BgIOThr~Pool #N` in Firefox).
- Chromium's first rename (`/tmp/... -> .crdownload`, `EXDEV` across devices) and cache renames
  have no partial-suffix `old_path` and mark nothing.
- The Firefox family is also matched by shape (decision of 2026-11-12 on #221): the file name is
  `firefox`, `firefox-bin` or `firefox-esr` **and** the parent directory is named `firefox` or
  `firefox-esr`. That covers a Mozilla tarball (`<dir>/firefox/firefox-bin`), the Snap
  (`/snap/firefox/<rev>/usr/lib/firefox/firefox`), Debian's `/usr/lib/firefox-esr/firefox-esr` (Debian 13 VM, 2026-11-12: read from
  `/proc` under `strace` and confirmed in the sensor's `file_rename` event, kernel 6.12; an end-to-end run there, headless
  `firefox-esr` downloading an ELF that was then run, raised T1204.002 `marked by firefox-esr` in 2 of
  2 runs, and nothing for a `curl` plus `mv` control) and a
  Flatpak-shaped `/app/lib/firefox/firefox`; not `/usr/bin/firefox` (the launcher, parent `bin`),
  not `/tmp/other/firefox`, not a fork under another directory name (`librewolf`, `firefox-developer-edition`; the Developer Edition
  tarball under `/opt/firefox-developer-edition/` was captured on 2026-11-16 and raises nothing).
  A false match only arms the signature-gated T1204.002 on an exec of the renamed file; a miss hides a
  real download. Case-sensitive.
- The Chromium Snap is matched by its layout, not by the list: `/snap/chromium/<revision>/usr/lib/chromium-browser/chrome`,
  the revision being digits only (captured 2026-11-16 on Ubuntu 26.04.1, #267). The file is `chrome` there, so the
  distribution entry does not cover it. `current`, a non-numeric revision and any other file or depth do not match.
  That Snap reports the rename under its own home, `<home>/snap/chromium/<revision>/Downloads/<file>`, a symlink to
  `<home>/Downloads`; the mark is also recorded at `<home>/Downloads/<file>` so that a run from the real directory joins.
  The alias is made only for that Snap's own image (another browser renaming into a `snap/chromium` directory gets
  none), and the two records are twins: an exec from either path alerts once, and a re-download re-arms both. The
  alert reaches the other record only while that record still points back; one replaced by another download of the
  same name (a different file) is not silenced.
  Only the default `Downloads` name: on a non-English desktop the directory has the localized name
  (`Téléchargements`) and no alias is made, so that case is **not covered**. No path is resolved, the alias is a
  guess about the symlink.
- Adding another browser is one line in `BROWSER_DOWNLOAD_IMAGES`. It holds only the images a capture
  showed (2026-11-10, Fedora 43 lab VM): Chromium and Firefox from the distribution packages,
  and the vendor packages of Chrome (`/opt/google/chrome/chrome`), Edge
  (`/opt/microsoft/msedge/msedge`), Brave (`/opt/brave.com/brave/brave`), Opera
  (`/usr/lib64/opera-stable/opera`) and Vivaldi (`/opt/vivaldi/vivaldi-bin`).
- An empty or absent `executable_path` (the sensor lost the `/proc/<pid>/exe` race) is read from the
  lineage, in this order: the image of the exec the agent recorded for the renaming pid, if its
  incarnation stamp matches; otherwise the image recorded for the parent, if the parent's stamp matches
  (a process forked without an exec, such as a Chromium zygote child). A process already running when the
  agent started has no exec event: `seed_processes` records its `/proc/<pid>/exe` at start-up, with the
  incarnation stamp the sensor puts on that process's events (a link the agent cannot read, or one ending in
  ` (deleted)` because the file was replaced, is left out). A recorded
  image that is empty counts as lost, at each step: it falls through to the parent. A pid with
  no recorded image and no known parent marks nothing.
  Two consequences of seeding, both outside T1204.002. The seeded image fills `pid_image_path`, which the
  credential-read, impact, network-flow, LSASS and set-time rules also read: for a process that started
  before the agent, their image-based exclusions now apply, where the name alone decided before
  (pinned for the credential read by `an_image_seeded_at_startup_applies_the_image_based_exclusion`; the other
  readers share the lookup and are not pinned one by one). And a seeded fact carries the stamp of its process, derived once, by the
  sensor's `primed_generation` (the agent binary reads `/proc` with the sensor's `read_seed_processes`, and
  `rules` takes the result without reading `/proc` itself), so it answers for that incarnation only: a seeded
  pid that dies and is reused by a process that forks without an exec inherits neither the image nor the
  comm, and falls back to its parent (`a_fact_seeded_at_startup_matches_its_own_incarnation_only`); a seeded
  auth-stack pid (`sshd`, `su`, `unix_chkpwd`) keeps no `/etc/shadow` exclusion for a reused pid
  (`a_seeded_auth_stack_pid_is_not_inherited_by_a_reused_pid_that_reads_etc_shadow`). Where a stamp is
  unreadable (`starttime` missing) or the event has none (macOS), the lookup cannot tell and the seeded fact
  answers, as for the other pid tables. A resolved image always wins, even when it is not a browser, and
  the pid's own non-browser exec wins over a browser parent (a helper such as `cp` run from the browser
  marks nothing). Unit-tested, and run on a lab VM on 2026-11-19 with a synthetic
  renamer at the Firefox ESR path (Debian 13): 56 of 60 renames arrived with an empty image, 32 execs raised
  T1204.002 (28 of them on such a rename) and the same helper from a non-browser path raised none. The fallback
  needs the renamer's exec to be recorded before its rename, and the downloaded file's exec to come after
  the rename. No capture shows a real browser losing the race. What is still unchecked is listed under
  "Not verified" in [attack-coverage.md](../attack-coverage.md).

## Signature-gated findings

Some findings are only true when the executed image is not validly signed. T1204.002 (a
downloaded file run within the provenance window) is the current one: almost every installer a
user downloads and runs is signed. But the signature is computed on the enrichment worker,
after the rules have run ([enrichment.md](enrichment.md)). So the rule returns a
[`SignatureGatedAlert`](../../crates/rules/src/signature_gate.rs) instead of an `Alert`:

```mermaid
flowchart LR
    R[check_quarantined_exec] -->|SignatureGatedAlert| Q{EnrichQueue full?}
    Q -->|yes| U[unverified → Alert now]
    Q -->|no| W[worker: Enricher::enrich_uncached]
    W --> I{image identity at exec == verified file?}
    I -->|no / unknown| X[unconfirmed_image → Alert]
    I -->|yes| V{Valid && chain_verified?}
    V -->|yes| N[no alert]
    V -->|no| A[Alert, message names the verdict]
```

`resolve(ImageSignature)` suppresses the alert only for `Signature::Valid` **with**
`chain_verified`. That is Authenticode on Windows. On macOS `Valid` also covers ad-hoc
signatures, which the linker puts on every arm64 binary, attacker-built ones included. Losing
the verdict (queue full, unreadable image) raises the alert; it never drops it.

The verdict describes the file at the image path when the worker opens it. A dropper on
Windows can rename itself and put a signed binary at its old path before the worker gets
there. To catch that, the sensor records the image's file identity at exec
(`ExecEvent::image_file_id`). The worker compares it with the identity of the file it verified
(`image_confirmed` in [`enrich_queue.rs`](../../crates/pipeline/src/enrich_queue.rs)), and on a mismatch
the alert resolves as not verified. Identity is captured on Windows only, and only as early as
the ETW callback. The window between process start and that callback is still open
([#46](https://github.com/synthaea-lab/agent/issues/46)).

## Configuration

The rules read only the `[detection]` table of `agent.toml`
([`DetectionConfig`](../../crates/config/src/schema.rs)). All three knobs serve ODD-HOUR-LOGON:

| Key | Default | Effect |
| --- | --- | --- |
| `utc_offset_minutes` | absent (platform zone used) | fixed offset, -720..=840, overrides the platform zone; does not follow daylight saving |
| `work_hours` | `[7, 20]` | ordinary local hours `[start, end)`; `start > end` wraps midnight |
| `odd_hour_exempt_accounts` | empty | `NAME` or `NAME\|SID` (SID prefix with `*`); at most 64 |

Each setter (`set_local_utc_offset_minutes`, `set_work_hours`, `set_odd_hour_exempt_accounts`,
`set_local_zone`) refuses an invalid value and keeps the previous one. Platform time-zone
verification and window calibration are tracked in
[#15](https://github.com/synthaea-lab/agent/issues/15).

## Failure modes

| Condition | Behaviour |
| --- | --- |
| A table reaches its cap | LRU eviction. A forgotten key can re-alert once; first-seen tables log each eviction rise |
| Parent not in the cache and gone from `/proc` | parent-name rules cannot fire for that exec |
| Linux `comm` truncated to 15 bytes | T1105 compares `comm` to the downloaded file's basename, so a longer name does not match |
| Linux browser download, resolved image not a browser image (`is_browser_download_image`), or no image anywhere in the lineage | no T1204.002 mark: the join is keyed on the renaming process's image, never `comm`. An empty image falls back to the lineage (the pid's own recorded exec, then its parent's); a pid nobody saw exec marks nothing |
| A downloaded script run through an interpreter | image is the interpreter; T1204.002 and T1105 do not join |
| Events out of order across sensor threads | windows tolerate it; deferred findings wait for the clock |
| No generation stamp (macOS) | pid-only behaviour, recycled pids possible |

## Testing

- [`crates/rules/src/tests/`](../../crates/rules/src/tests/mod.rs) has about 30 files, one per
  rule family (`linux.rs`, `windows.rs`, `logon.rs`, `privesc.rs`, ...), with over 800 tests.
  [`tests/mod.rs`](../../crates/rules/src/tests/mod.rs) holds the event builders. Each family
  pins the positive case, its benign lookalikes (one per exclusion) and the window edges.
- [`rdp.rs`](../../crates/rules/src/rdp.rs) and [`sudo.rs`](../../crates/rules/src/sudo.rs)
  carry proptest suites for the failure-then-success joins.
- Sink-level tests in [`crates/pipeline/src/sink/tests.rs`](../../crates/pipeline/src/sink/tests.rs) check that each event type
  reaches its rule through the real dispatcher, for example
  `set_time_event_reaches_the_timestomp_rule_through_the_real_sink`.
