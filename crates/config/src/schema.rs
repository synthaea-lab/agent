//! Types describing what the on-disk `agent.toml` file carries.
//!
//! Every field mirrors a configuration design decision or an obvious operational
//! setting. The struct layout **is** the file format — a new field is a
//! schema-visible change; a rename is a breaking change that requires a
//! [`SCHEMA_VERSION`] bump.
//!
//! ## Absent-field policy
//!
//! Every sub-section is serde-required (no `#[serde(default)]` on the
//! top-level struct), so a missing section fails the parse with a precise
//! error the operator can act on — silent defaults would defeat the
//! fail-fast rule from the configuration design. Inside a section, primitive fields that
//! do have a documented default value use `#[serde(default = "...")]` so
//! the template stays short without making the type ambiguous.

use std::{path::PathBuf, time::Duration};

use serde::Deserialize;

use crate::secret::SecretRef;

/// The schema version this build understands; a mismatching file fails the load
/// rather than being half-read. Bump only on a breaking change; additive fields with
/// `#[serde(default)]` do not require a bump.
pub const SCHEMA_VERSION: u32 = 1;

/// The whole `agent.toml` document, deserialized.
///
/// A file whose `schema_version` doesn't equal [`SCHEMA_VERSION`] fails to
/// load with [`crate::ConfigError::SchemaVersionMismatch`] before any of the
/// fields below are inspected — old configs never smuggle their way through
/// as "close enough".
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Must equal [`SCHEMA_VERSION`]. Present in every file, at the top, so
    /// `head -1 agent.toml` is enough to know which build shape it targets.
    pub schema_version: u32,
    /// How the agent reaches its control plane.
    pub server: ServerConfig,
    /// Where and how the agent logs.
    pub log: LogConfig,
    /// Where the agent keeps its on-disk state (spool, cache, model store).
    pub storage: StorageConfig,
    /// Local IPC binding read by `crates/ipc` (issue #26).
    pub ipc: IpcConfig,
    /// Boot-time resource ceilings.
    pub resources: ResourcesConfig,
    /// Content-distribution assignment (issue #30). The one
    /// optional section: an absent `[updates]` table means "no ring
    /// assigned", never a default ring.
    #[serde(default)]
    pub updates: UpdatesConfig,
    /// Service logs the agent reads (issue #478). Optional: an
    /// absent `[logs]` table means no source, never a discovered one.
    #[serde(default)]
    pub logs: LogsConfig,
    /// Decoy files the agent plants (issue #81). Optional: an absent
    /// `[deception]` table plants nothing, never a default location.
    #[serde(default)]
    pub deception: DeceptionConfig,
    /// Facts about the host the detection rules cannot read from its events. Optional: an
    /// absent `[detection]` table turns the rules that need them off.
    #[serde(default)]
    pub detection: DetectionConfig,
    /// Where the installed service loads its signed response policy from (issue #25). Optional:
    /// an absent `[response]` table, and an absent policy file, both mean observe-only — the
    /// installed service never arms a kill or quarantine unless a valid signed policy says so.
    #[serde(default)]
    pub response: ResponseConfig,
}

/// The `[response]` table (issue #25): how the installed service arms automated response.
///
/// The service (started by the watchdog as `agent run --alerts <path>`) passes no
/// `--enable-kill`/`--enable-quarantine` flags, so without this table it observes only. A signed
/// `policy::Policy` document at [`Self::policy_path`] (or the conventional default beside
/// `agent.toml`) is verified against the embedded policy key and, only then, may turn an action
/// on. Nothing here can arm an action by itself: it only says where the signed document lives.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResponseConfig {
    /// Absolute path to the signed response-policy document. Absent: the service looks for
    /// `response-policy.json` beside the resolved `agent.toml`, and if that is absent too it
    /// stays observe-only. A present-but-unverifiable file (missing, malformed, unsigned, wrong
    /// key, or wrong schema) never arms anything — it is rejected and the service stays
    /// observe-only (`delivery::response_policy`, `docs/response.md`).
    #[serde(default)]
    pub policy_path: Option<PathBuf>,
}

/// The `[detection]` table (<https://github.com/synthaea-lab/agent/issues/17>): what the operator knows about this host that no event
/// carries.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DetectionConfig {
    /// The host's local time as minutes east of UTC (`120` for UTC+2, `-300` for UTC-5),
    /// between -720 and 840. Events carry UTC only, so the ODD-HOUR-LOGON rule (T1078) needs the
    /// host's local time: the agent asks the platform's time zone (daylight saving included,
    /// <https://github.com/synthaea-lab/agent/issues/15>) and this setting **overrides** it, for a host whose zone is wrong or absent.
    /// Fixed: it does not follow daylight saving, so set the offset the host is on for most of
    /// the year, or change it when the clocks do. Absent by default.
    #[serde(default)]
    pub utc_offset_minutes: Option<i32>,
    /// The local hours `[start, end)` in which a logon is ordinary, for ODD-HOUR-LOGON (<https://github.com/synthaea-lab/agent/issues/64>):
    /// `[7, 20]` is the default. `start` is 0 to 23, `end` 1 to 24, and they differ. `start`
    /// greater than `end` is an overnight window (`[22, 6]` is a night shift: 22:00 to 06:00
    /// is ordinary and the day is not). Absent by default.
    #[serde(default)]
    pub work_hours: Option<[u32; 2]>,
    /// Accounts whose odd-hour logons are expected, for ODD-HOUR-LOGON (<https://github.com/synthaea-lab/agent/issues/64>): on-call staff,
    /// and the service or batch account of a schedule. Each entry is `NAME` or `NAME|SID`.
    /// `NAME` is matched against the account **as the logon reports it**, case aside. The
    /// Windows logon event (4624) reports the bare `TargetUserName` with no domain, so a bare
    /// entry such as `svc_backup` exempts **any** account of that name on that host, including a
    /// local one an intruder with local admin creates under it; the name is the one thing the
    /// intruder chooses. A `CORP\svc_backup` entry matches only an event that reports exactly
    /// that string, which no sensor does for a logon today, and a UPN (`svc_backup@corp.com`)
    /// or `corp/svc_backup` is another string that a bare entry does not match.
    /// `NAME|SID` binds the entry to the account's SID, which the Windows event carries and an
    /// intruder cannot choose: `svc_backup|S-1-5-21-1111-2222-3333-1004` exempts that account
    /// only, `svc_backup|S-1-5-21-1111-2222-3333-*` any account of that name under that domain
    /// (or machine) SID prefix. A prefix entry exempts any account of that name that the
    /// prefix's authority can create: a local admin can still create a look-alike under a
    /// machine prefix, and anyone who can create domain accounts under a domain prefix. Prefer
    /// the exact SID. An event with no SID (Linux and macOS logons) is not exempt
    /// under such an entry. Only the odd-hour rule skips them: FIRST-SEEN-LOGON still reads
    /// them. Empty by default, on purpose: nothing is exempt until the operator says so.
    #[serde(default)]
    pub odd_hour_exempt_accounts: Vec<String>,
}

/// Most accounts `[detection] odd_hour_exempt_accounts` may list.
pub const MAX_ODD_HOUR_EXEMPT_ACCOUNTS: usize = 64;

/// Most directories one agent plants canaries in. Each directory gets one canary per
/// kind, so the count of decoys on disk is bounded by this and nothing else.
pub const MAX_CANARY_DIRS: usize = 16;

/// Most executables `[deception] allow_exe` may list.
pub const MAX_CANARY_ALLOW_EXES: usize = 32;

/// The `[deception]` table: where canary files go. Off unless the operator names
/// directories, because a decoy belongs where nothing legitimate reads it and only
/// the operator knows which directories those are on this host.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeceptionConfig {
    /// Existing directories that each receive one canary per kind. Empty by default.
    #[serde(default)]
    pub canary_dirs: Vec<PathBuf>,
    /// Executables whose touches of a canary are not a detection: indexers and backup
    /// agents that walk every directory. Absolute paths, matched against the toucher's
    /// resolved executable, never its name; the agent also requires the path to be a
    /// trusted system location. Empty by default.
    #[serde(default)]
    pub allow_exe: Vec<PathBuf>,
}

/// Most log sources one agent reads. Each is a tailed file and a parser fed by
/// text an attacker chooses, so the set is declared, bounded and small.
pub const MAX_LOG_SOURCES: usize = 16;

/// The `[logs]` table: service logs declared by the operator.
///
/// Not to be confused with `[log]` ([`LogConfig`]), which is where the agent
/// writes *its own* log.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogsConfig {
    /// One `[[logs.sources]]` entry per file. Empty by default.
    #[serde(default)]
    pub sources: Vec<LogSourceConfig>,
}

/// One declared service log: a file and the fixed preset it is parsed with.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogSourceConfig {
    /// Absolute path of the log file. The agent reads it; it never creates it.
    pub path: PathBuf,
    /// Which preset parses it. Explicit, never auto-detected.
    pub kind: LogSourceKind,
}

/// The presets the log-ingestion design puts in v1. There is no free-form pattern: a custom
/// `LogFormat` is reported as a misparsing source, not guessed at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogSourceKind {
    /// Apache `common` (`%h %l %u %t "%r" %>s %b`).
    AccessCommon,
    /// Apache `combined` or nginx's default `combined`.
    AccessCombined,
    /// `MySQL` or `MariaDB` error log, for failed logins.
    MysqlError,
}

/// Rings a content manifest can target. A plain list rather than
/// an enum: the wire format carries the ring as a string and the server owns
/// the set, so this only rejects typos before a fetch is attempted.
pub const CONTENT_RINGS: [&str; 4] = ["canary_0", "canary_1", "canary_2", "prod"];

/// Which content ring this install is assigned to.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpdatesConfig {
    /// One of [`CONTENT_RINGS`]. Absent means unassigned: `agent
    /// apply-content-manifest` then needs `--ring` and refuses to guess,
    /// because silently landing an agent in `prod` would defeat the canary
    /// rollout (fail fast).
    #[serde(default)]
    pub ring: Option<String>,
}

/// Control-plane reachability and offline-mode fallback.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    /// Absolute URL of the control plane's ingest endpoint (`https://...`).
    /// Empty or non-`https://` values fail validation.
    pub control_plane_url: String,
    /// Path to the client mTLS certificate (PEM) presented to the control
    /// plane.
    pub mtls_cert: PathBuf,
    /// Path to the client mTLS private key (PEM). Its **passphrase** is a
    /// secret and lives in [`Self::mtls_passphrase`] as a reference.
    pub mtls_key: PathBuf,
    /// Reference to the private-key passphrase. Never a cleartext literal;
    /// see [`SecretRef`] and the configuration design.
    pub mtls_passphrase: SecretRef,
    /// Path to a PEM bundle of the CA(s) that sign the control plane's server
    /// certificate, for a control plane on a private CA (#658). When set, **only**
    /// these roots are trusted, not the built-in public ones; when absent, the
    /// built-in roots apply. A CA is not a credential, so it also applies to a
    /// server named by hand on the command line.
    #[serde(default)]
    pub ca_cert: Option<PathBuf>,
    /// If `true`, the agent continues to operate against its cached policy
    /// snapshot when the control plane is unreachable. If `false`, an
    /// unreachable control plane is a hard failure at boot.
    #[serde(default = "default_offline_fallback")]
    pub offline_fallback: bool,
}

/// Logging destination and verbosity.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LogConfig {
    /// Directory the agent writes its rotated log files into. The agent
    /// creates it at boot if it doesn't already exist.
    pub dir: PathBuf,
    /// Default log verbosity. Accepted values: `trace`, `debug`, `info`,
    /// `warn`, `error`. Case-insensitive; anything else fails validation.
    #[serde(default = "default_log_level")]
    pub level: String,
    /// Maximum on-disk size of the log directory, in mebibytes. Zero means
    /// "no cap" and fails validation — the operator must opt into
    /// unbounded logging with a comment, not by omission.
    #[serde(default = "default_log_max_mb")]
    pub max_mb: u64,
}

/// State locations. Everything under `state_dir` is agent-writable and
/// survives reboots; nothing under it is operator-editable at runtime.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// Root directory for agent state (spool, cache, model registry).
    pub state_dir: PathBuf,
    /// Maximum on-disk size of the event spool, in mebibytes: the cap the upload
    /// spool is opened with (#604; it used to be a fixed 64 MiB whatever this said).
    /// Past it the oldest segments are shed and counted as `spool_dropped` in the
    /// health beacon. A cap, not a reservation: nothing is preallocated and the
    /// agent does not check that the disk has this much room.
    #[serde(default = "default_spool_max_mb")]
    pub spool_max_mb: u64,
}

/// Where the agent listens for admin commands (issue #26).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcConfig {
    /// Absolute path to the Unix domain socket (Linux, macOS) or Windows
    /// named-pipe name (`\\.\pipe\synthaea-agent`). One field, two
    /// platforms — validation checks the shape against the current OS.
    pub endpoint: String,
}

/// Boot-time resource ceilings enforced by the agent before any sensor
/// initialization.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourcesConfig {
    /// Size of the tokio worker pool. Zero delegates to tokio's default
    /// heuristic (`num_cpus`), which is the recommended value on hosts
    /// where the agent is not intentionally boxed by cgroup CPU limits.
    #[serde(default = "default_worker_threads")]
    pub worker_threads: u32,
    /// Maximum backoff, in **milliseconds**, applied between successive
    /// reconnection attempts to the control plane. Deserialized as an
    /// integer to keep the file format machine-parseable across languages;
    /// exposed as a [`Duration`] via [`Self::max_reconnect_backoff`].
    #[serde(
        default = "default_reconnect_backoff_ms",
        rename = "max_reconnect_backoff_ms"
    )]
    pub max_reconnect_backoff_ms: u64,
}

impl ResourcesConfig {
    /// Typed view over [`Self::max_reconnect_backoff_ms`]. Kept separate so
    /// the serde surface stays operator-friendly (integers, no unit suffix
    /// ambiguity).
    #[must_use]
    pub fn max_reconnect_backoff(&self) -> Duration {
        Duration::from_millis(self.max_reconnect_backoff_ms)
    }
}

fn default_offline_fallback() -> bool {
    true
}
fn default_log_level() -> String {
    "info".to_string()
}
fn default_log_max_mb() -> u64 {
    1024
}
fn default_spool_max_mb() -> u64 {
    4096
}
fn default_worker_threads() -> u32 {
    0
}
fn default_reconnect_backoff_ms() -> u64 {
    60_000
}
