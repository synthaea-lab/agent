//! `agent` — entry point of the Synthaea agent.
//!
//! Walking-skeleton scope (issue #8): sensor -> schema -> rules -> sinks in one
//! process. The correlator, ML scoring, and Sigma engines join the pipeline as their
//! crates are migrated (M2) — `DetectionSink` is where they plug in.
//!
//! Layout: `commands` carries all the `cfg(target_os)` (sensor selection, rule
//! seeding); `sink` the agent's `EventSink` wiring events into the detection engines
//! and the output sinks; `heartbeat` the progress-backed liveness signal the
//! watchdog polls (#102); `silence` per-sensor silence detection via
//! `tamper::heartbeat`, wired into the health beacon and a real local alert (#71);
//! `integrity` periodic re-verification of the installed binaries against the
//! signed release manifest `updater` persisted at promote time — the real root of
//! trust `silence` alone cannot provide (#71/#30, Linux only);
//! `protected` watches the agent's own on-disk footprint for a foreign writer (#71);
//! `kill_loudness` attributes who sent a catchable termination signal before the
//! agent actually dies (#71).

// Production locks go through `workers::sync::{LockExt, RwLockExt, CondvarExt}` (the agent's
// poisoned-lock policy): a bare `unwrap` on a lock would bring the panic-on-poison back, and a
// panicking thread would then take the capture thread down with it. Test code is exempt.
#![cfg_attr(not(test), deny(clippy::unwrap_used))]

#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    allow(dead_code)
)]
mod commands;
mod deception;
#[cfg_attr(
    not(any(target_os = "linux", target_os = "macos", windows)),
    allow(dead_code)
)]
mod host_counters;
// Linux-only: the module calls raw POSIX signal APIs (sigemptyset, pthread_sigmask,
// sigwaitinfo) that the `libc` crate does not have on Windows.
#[cfg(target_os = "linux")]
mod kill_loudness;
#[cfg(target_os = "linux")]
mod log_sources;
#[cfg(target_os = "linux")]
mod memscan;

use clap::{Parser, Subcommand};
#[cfg(target_os = "linux")]
use delivery::release::cmd_apply_release;
use delivery::{
    content,
    control_plane::{ControlPlaneEndpoint, ControlPlaneOverrides},
    rotation, trust, upload,
};

/// `apply-release` on an OS where the agent has no self-update yet.
#[cfg(not(target_os = "linux"))]
fn cmd_apply_release(
    _endpoint: &ControlPlaneEndpoint,
    _base_dir: &std::path::Path,
    _restart: bool,
    _allow_test_key: bool,
) -> anyhow::Result<()> {
    anyhow::bail!("binary self-update is Linux-only")
}

/// The TLS flags of every subcommand that talks to the control plane. `--server` is not one
/// of them: whether it is required, and what leaving it out means, differs per subcommand.
#[derive(clap::Args)]
struct TlsArgs {
    /// Client mTLS certificate (PEM) to present to the control plane, given with its `--key`.
    /// Without `--server` the pair replaces `server.mtls_cert`/`mtls_key` from `agent.toml`; a
    /// server named with `--server` is presented only the pair given here, never the configured
    /// one, and without one it connects without mTLS (a dev server, or a server that
    /// authenticates another way).
    #[arg(long, requires = "key")]
    cert: Option<std::path::PathBuf>,
    /// Client mTLS private key (PEM), the one of `--cert`, given with it.
    #[arg(long, requires = "cert")]
    key: Option<std::path::PathBuf>,
    /// PEM bundle of the only CA(s) trusted for the control plane's certificate, for one on a
    /// private CA. Left unset, `server.ca_cert` from `agent.toml`; with neither, the built-in
    /// public roots.
    #[arg(long)]
    ca_cert: Option<std::path::PathBuf>,
}

impl TlsArgs {
    /// The control plane at `server` (this install's own when `None`), reached with these
    /// flags and what `configured` fills in.
    fn resolve(
        self,
        server: Option<String>,
        configured: &config::ServerConfig,
    ) -> ControlPlaneEndpoint {
        let Self { cert, key, ca_cert } = self;
        ControlPlaneEndpoint::resolve(
            ControlPlaneOverrides {
                server,
                // Parsing refuses one half without the other (`requires`): both, or neither.
                client_cert: cert.zip(key),
                ca_cert,
            },
            configured,
        )
    }
}

/// `--allow-test-key`, for the subcommands that act on a signed manifest. The flag exists only
/// in a `test-key` build, so a packaged agent cannot be told to trust the public test key.
/// Each subcommand replaces the help with its own risk: what a forged manifest gets an
/// attacker differs (weakened detection, replaced keys, code run as root), and the operator
/// acknowledges that one.
#[derive(clap::Args)]
struct TestKeyArgs {
    /// Acknowledge that this build verifies manifests against the public test key.
    #[cfg(feature = "test-key")]
    #[arg(long)]
    allow_test_key: bool,
}

impl TestKeyArgs {
    /// Whether the public test key was acknowledged.
    #[cfg(feature = "test-key")]
    fn acknowledged(&self) -> bool {
        self.allow_test_key
    }

    /// Never: a build without the flag has nothing to acknowledge.
    #[cfg(not(feature = "test-key"))]
    fn acknowledged(&self) -> bool {
        false
    }
}

#[derive(Parser)]
#[command(name = "agent")]
struct Cli {
    /// Path to the agent configuration file (TOML). Discovery order: this
    /// flag, then the `SYNTHAEA_CONFIG` env var, then the OS default path.
    /// The agent refuses to start without a valid config — this is
    /// intentional; there is no in-memory default.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<std::path::PathBuf>,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Checks that the environment can load the collectors, without attaching them
    /// (no event capture and no persistent effect).
    Status,
    /// Loads the collectors and runs detection until Ctrl-C.
    Run {
        /// JSON-Lines file alerts are appended to.
        #[arg(long, default_value = "alerts.ndjson")]
        alerts: std::path::PathBuf,
        /// JSON-Lines file every normalized event is appended to (raw capture,
        /// consumed by ML calibration and lab assertions). Off unless given: the
        /// file grows without bound and is no part of a production run, so the
        /// packaged service never writes it (#559).
        #[arg(long)]
        events: Option<std::path::PathBuf>,
        /// Enables automated process termination on a high-confidence correlated
        /// verdict (issue #25). Off by default: observe-only — logs what would have
        /// been killed without acting. See `policy::ResponsePolicy`.
        #[arg(long)]
        enable_kill: bool,
        /// Prints each alert's whole message on stderr, command line included
        /// (#319). Off by default: stderr gets the technique, pid and comm, and the
        /// full message goes to the alerts file and `cli detections` either way.
        #[arg(long)]
        alert_details: bool,
        /// Enables automated quarantine of a payload a scan confirms malicious
        /// (issue #25). Off by default: observe-only. See `policy::ResponsePolicy`.
        #[arg(long)]
        enable_quarantine: bool,
        /// Enables TLS plaintext capture via `SSL_read`/`SSL_write` uprobes (issue #90):
        /// pre-encryption content visibility, budgeted and redacted. Off by default —
        /// captures process traffic before it's encrypted, opt-in only. Linux only.
        #[arg(long)]
        enable_tls_capture: bool,
        /// Enables shell readline capture (bash/zsh interactive commands, issue #90):
        /// catches shell builtins and history-evading input `execve` never sees. Off
        /// by default, redacted. Linux only.
        #[arg(long)]
        enable_readline_capture: bool,
        /// Enables DNS resolution capture via a `getaddrinfo(3)` uprobe (issue
        /// #267 Phase 1/#458): query name + up to eight ordered resolved addresses
        /// (truncation is marked), for DNS-based C2/tunneling/exfiltration visibility.
        /// Off by default, sensitive TLDs redacted. Linux only.
        #[arg(long)]
        enable_dns_capture: bool,
        /// Control-plane base URL, overriding `server.control_plane_url` from
        /// `agent.toml`. Left unset, the agent uploads to the configured control plane
        /// (store-and-forward, at-least-once; the spool sheds oldest past its byte cap),
        /// presenting `server.mtls_cert`/`mtls_key`. A server named here never receives
        /// the configured client certificate: pass `--cert`/`--key` for one that needs it.
        #[arg(long, conflicts_with = "standalone")]
        server: Option<String>,
        /// Run without uploading anything: events stay local, as before the agent read
        /// its control plane from `agent.toml`.
        #[arg(long)]
        standalone: bool,
        #[command(flatten)]
        tls: TlsArgs,
        /// Where downloaded content lives (issue #30) — the detection sink
        /// loads Sigma/YARA rules from `<content-dir>/rules/{sigma,yara}`.
        /// Defaults to `<storage.state_dir>/content`, exactly like
        /// `apply-content-manifest`'s `--content-dir`, so what an apply
        /// writes is what this agent loads. To run against the in-repo
        /// content (`rules/sigma`, `rules/yara`) pass `--content-dir .`.
        #[arg(long)]
        content_dir: Option<std::path::PathBuf>,
    },
    /// Captures a baseline of healthy activity to train the ML models: records the
    /// command lines of exec events that trigger no deterministic rule, as
    /// JSON-Lines consumable by `synthaea_ml` training. Run ~10 min on a clean host.
    CaptureBaseline {
        /// JSON-Lines output file.
        #[arg(long, default_value = "baseline_capture.jsonl")]
        output: std::path::PathBuf,
    },
    /// Raw capture of all events as JSON-Lines, without evaluating any rules —
    /// feeds ML baseline/calibration work.
    CaptureEvents {
        /// JSON-Lines output file.
        #[arg(long, default_value = "events.jsonl")]
        output: std::path::PathBuf,
    },
    /// Fetches and verifies the content manifest for a ring (issue
    /// #30/#73): reports which rules/models/policy entries have changed since
    /// this agent's last applied release. Does not download artifacts or apply
    /// anything — a first, real, testable slice of content distribution, not
    /// the full pipeline.
    CheckContentManifest {
        /// Control-plane base URL (e.g. `https://api.synthaea.example.com`).
        #[arg(long)]
        server: String,
        /// Canary ring this agent is assigned to (`canary_0`/`canary_1`/`canary_2`/`prod`).
        #[arg(long)]
        ring: String,
        #[command(flatten)]
        tls: TlsArgs,
        /// Where this agent's own record of already-applied content lives.
        /// Missing means a fresh install — every manifest entry is reported
        /// as needing a fetch.
        #[arg(long, default_value = "content-state.json")]
        state: std::path::PathBuf,
    },
    /// Fetches, verifies, downloads, and applies the content manifest for a
    /// ring (issue #30/#73): everything `check-content-manifest`
    /// does, plus actually downloading each missing/stale entry from
    /// `/api/content/artifact`, verifying its SHA-256, and writing it under
    /// `--content-dir`. Does not reload anything into a running
    /// `DetectionSink` — that's a follow-up, not this slice.
    #[cfg_attr(feature = "test-key", command(mut_arg("allow_test_key", |arg| arg.help(
        "Acknowledge that this build verifies content against the public test key, so anyone \
         who can serve the content routes can weaken detection. Exists only in a `test-key` \
         build, for lab and development use"
    ))))]
    ApplyContentManifest {
        /// Control-plane base URL (e.g. `https://api.synthaea.example.com`).
        /// Left unset, the command uses `server.control_plane_url` and the
        /// `server.mtls_cert`/`mtls_key` pair from `agent.toml`; given, it
        /// talks to exactly that server with mTLS only if `--cert`/`--key`
        /// are given too.
        #[arg(long)]
        server: Option<String>,
        /// Canary ring this agent is assigned to (`canary_0`/`canary_1`/`canary_2`/`prod`).
        /// Left unset, `updates.ring` from `agent.toml`; with neither, the
        /// command refuses rather than guess a ring.
        #[arg(long)]
        ring: Option<String>,
        #[command(flatten)]
        tls: TlsArgs,
        /// Where downloaded content is written, mirroring each entry's
        /// manifest `path` underneath it (e.g. `rules/beacon.sigma`). Left
        /// unset, defaults to `content` under `storage.state_dir`. Given
        /// explicitly, must still resolve under `storage.state_dir` (PR #520
        /// review) — this agent refuses a path outside it.
        #[arg(long)]
        content_dir: Option<std::path::PathBuf>,
        /// Where this agent's own record of already-applied content lives.
        /// Missing means a fresh install — every manifest entry is
        /// downloaded and applied. Left unset, defaults to
        /// `content-state.json` under `storage.state_dir` — this file is the
        /// only thing standing between the agent and a replayed old signed
        /// manifest, so (like `--content-dir`) an explicit value must still
        /// resolve under `storage.state_dir` or this agent refuses to run.
        #[arg(long)]
        state: Option<std::path::PathBuf>,
        #[command(flatten)]
        test_key: TestKeyArgs,
    },
    /// Fetches the signed binary release the server offers, verifies it, stages it
    /// under `<state_dir>/versions/vN`, repoints `current` at it, and restarts the
    /// service onto it (issue #30). The new release starts on
    /// probation: the watchdog rolls it back and bans it if the agent never shows
    /// progress. Linux only.
    #[cfg_attr(feature = "test-key", command(mut_arg("allow_test_key", |arg| arg.help(
        "Acknowledge that this build verifies releases against the public test key, so anyone \
         who can serve the release routes can get code run as root. Exists only in a \
         `test-key` build; for lab and development use only"
    ))))]
    ApplyRelease {
        /// Control-plane base URL, e.g. `https://edr.example.com`.
        #[arg(long)]
        server: String,
        #[command(flatten)]
        tls: TlsArgs,
        /// Stage and promote only; do not restart the service. The release runs
        /// at the next service start.
        #[arg(long)]
        no_restart: bool,
        #[command(flatten)]
        test_key: TestKeyArgs,
    },
    /// Fetches the key rotation the control plane offers (or reads one with `--file`), verifies
    /// it against the embedded `recovery` key and the keys this install trusts now, and records
    /// it under `storage.state_dir`: from then on `apply-release`, `apply-content-manifest` and
    /// the integrity check verify against the rotated keys. Nothing is recorded unless
    /// every check passes.
    #[cfg_attr(feature = "test-key", command(mut_arg("allow_test_key", |arg| arg.help(
        "Acknowledge that this build verifies rotations against the public test `recovery` \
         key, so anyone who can serve the rotation route could replace the keys releases are \
         verified against. Exists only in a `test-key` build, for lab and development use"
    ))))]
    ApplyKeyRotation {
        /// A rotation manifest file, instead of asking the control plane (offline and lab
        /// installs).
        #[arg(long, conflicts_with_all = ["server", "cert", "key"])]
        file: Option<std::path::PathBuf>,
        /// Control-plane base URL. Left unset (and without `--file`), the command uses
        /// `server.control_plane_url` and the `server.mtls_cert`/`mtls_key` pair from `agent.toml`.
        #[arg(long)]
        server: Option<String>,
        #[command(flatten)]
        tls: TlsArgs,
        #[command(flatten)]
        test_key: TestKeyArgs,
    },
    /// Replays a recorded `events.jsonl` through the detection pipeline offline and
    /// writes one case per entity: the fused verdict, with its techniques, engines and
    /// findings (ml#3). Event time drives the clocks, nothing is scanned or killed, and
    /// two replays of one file write the same cases.
    Replay {
        /// JSON-Lines events, as `run --events` records them.
        #[arg(long)]
        events: std::path::PathBuf,
        /// JSON-Lines file the replay's alerts are appended to.
        #[arg(long, default_value = "replay-alerts.ndjson")]
        alerts: std::path::PathBuf,
        /// JSON-Lines file the cases are written to (replaced).
        #[arg(long, default_value = "cases.jsonl")]
        cases: std::path::PathBuf,
        /// Content the replay loads Sigma rules from (`<content-dir>/rules/sigma`). YARA
        /// content is never used: a replay does not scan.
        #[arg(long, default_value = ".")]
        content_dir: std::path::PathBuf,
        /// Where the ML correlation model family is looked up, as `run` looks it up
        /// under the state directory. Without a model the belief is the hand-calibrated one.
        #[arg(long, default_value = "ml/registry")]
        model_root: std::path::PathBuf,
    },
    /// Writes feature vectors computed by the extractors the agent scores with, so the Python
    /// training uses them instead of keeping a copy. JSON Lines in and out, nothing is
    /// scanned or sent anywhere.
    MlFeatures {
        #[command(subcommand)]
        kind: MlFeaturesKind,
    },
    /// Lists or restores payloads automated quarantine moved aside (issue #25).
    /// The quarantine directory is derived from `--alerts` exactly as `run`
    /// derives it, so pass the same path the running agent was given.
    Quarantine {
        /// The alert log of the agent whose quarantine to act on; restores are
        /// audited into it.
        #[arg(long, default_value = "alerts.ndjson", global = true)]
        alerts: std::path::PathBuf,
        #[command(subcommand)]
        action: QuarantineAction,
    },
}

/// What `ml-features` computes.
#[derive(Subcommand)]
enum MlFeaturesKind {
    /// The 9 command-line features: reads one JSON string per line on the standard input (argv
    /// separated by NUL), writes one 9-number array per line.
    Cmdline,
    /// The feature names of every extractor and the lineage word lists, as one JSON object.
    Names,
    /// The 6 lineage features: reads one `{parent_comm?, parent_image_path?}` object per line
    /// on the standard input, writes one 6-number array per line.
    Lineage,
    /// The 2 rarity features: reads one `{sha256, snapshot, min_hosts}` object per line on the
    /// standard input (`snapshot` is an id of `--snapshots`, or null), writes one 2-number array
    /// per line.
    Rarity {
        /// JSON Lines of `{id, hosts_covered, common}`: the snapshots the lines refer to.
        #[arg(long)]
        snapshots: std::path::PathBuf,
    },
    /// One record per process incarnation (pid and process generation) of a capture: its exec
    /// fields, the 8 correlation features of its window and, with an exec, the 17 T1 features.
    Incarnations {
        /// The capture, as `run --events` records it.
        #[arg(long)]
        events: std::path::PathBuf,
        /// Window in seconds, ending at the incarnation's last event and holding the pid's events.
        /// Without it, the incarnation's own events, all of them.
        #[arg(long)]
        window: Option<f64>,
        /// Leave out the incarnations with fewer events than this in their window.
        #[arg(long, default_value_t = 1)]
        min_events: usize,
        /// Leave out the incarnations that never exec'd.
        #[arg(long)]
        require_exec: bool,
    },
    /// The 9 behaviour features of the LLR calibration: one `{pid, vectors}` line per process,
    /// one vector per window of `--window` seconds.
    Behavior {
        /// The capture, as `run --events` records it.
        #[arg(long)]
        events: std::path::PathBuf,
        /// Window in seconds.
        #[arg(long, default_value_t = 60.0)]
        window: f64,
    },
    /// The 8 correlation features of every process incarnation (pid and process generation) at
    /// several instants of its life, the way the agent scores it while it runs: one `{pid,
    /// generation, ts_ns, features, feature_names}` line per instant. The instants are the first
    /// connects, evenly spaced events and the last event.
    Snapshots {
        /// The capture, as `run --events` records it.
        #[arg(long)]
        events: std::path::PathBuf,
        /// Correlation window in seconds, ending at each instant.
        #[arg(long, default_value_t = 60.0)]
        window: f64,
        /// Leave out the instants with fewer modeled events than this in their window.
        #[arg(long, default_value_t = 1)]
        min_events: usize,
        /// The first this many connects of an incarnation are instants.
        #[arg(long, default_value_t = 40)]
        connect_instants: usize,
        /// This many evenly spaced instants per incarnation, on top of the connects.
        #[arg(long, default_value_t = 25)]
        regular_instants: usize,
    },
    /// The 31 extended correlation features (T2 v2) of every process incarnation at several
    /// instants of its life: one `{pid, generation, ts_ns, features, feature_names}` line per
    /// instant.
    SnapshotsV2 {
        /// The capture, as `run --events` records it.
        #[arg(long)]
        events: std::path::PathBuf,
        /// Correlation window in seconds, ending at each instant.
        #[arg(long, default_value_t = 60.0)]
        window: f64,
        /// Leave out the instants with fewer modeled events than this in their window.
        #[arg(long, default_value_t = 1)]
        min_events: usize,
        /// The first this many connects of an incarnation are instants.
        #[arg(long, default_value_t = 40)]
        connect_instants: usize,
        /// This many evenly spaced instants per incarnation, on top of the connects.
        #[arg(long, default_value_t = 25)]
        regular_instants: usize,
    },
    /// The 8 correlation features of every process of an `events.jsonl` capture: one
    /// `{pid, features, feature_names}` line per process, over its window at its last event.
    Correlation {
        /// The capture, as `run --events` records it.
        #[arg(long)]
        events: std::path::PathBuf,
        /// Correlation window in seconds.
        #[arg(long, default_value_t = 60.0)]
        window: f64,
        /// Leave out the processes with fewer modeled events than this in their window.
        #[arg(long, default_value_t = 1)]
        min_events: usize,
    },
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// Prints each quarantined payload's SHA-256 and original path.
    List,
    /// Puts a payload back at its original path. Refuses to overwrite a file
    /// that has taken its place, or to restore a payload altered since
    /// quarantine. The restored file stays read-only.
    Restore {
        /// The payload's SHA-256, as printed by `list`.
        sha256: String,
    },
}

fn main() -> std::process::ExitCode {
    match try_main() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("Error: {error:#}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn try_main() -> anyhow::Result<std::process::ExitCode> {
    let cli = Cli::parse();

    // `ml-features` computes numbers from files and standard input: it needs no install, and
    // the training machine that calls it has none. It runs before the configuration is read.
    if let Command::MlFeatures { kind } = cli.command {
        run_ml_features(kind)?;
        return Ok(std::process::ExitCode::SUCCESS);
    }

    // Load the local install configuration BEFORE anything else — logging
    // level, spool paths, and (soon) transport URLs all come from here, and
    // per the configuration design the agent fails fast if the file is missing or
    // invalid rather than fall back on invented defaults. `config::load`
    // returns a `ConfigError` whose Display already lists the paths it
    // tried, so `anyhow` propagates a copy-pasteable error message.
    let cfg = config::load(cli.config.as_deref())?;
    // Same discovery order `load` just used, re-derived rather than returned by it
    // (a pure, side-effect-free recomputation — `config::discover`'s own doc) so
    // `protected::protected_paths` (#71) watches the exact file that was actually
    // read, not a guessed default that could disagree with `--config`/`SYNTHAEA_CONFIG`.
    // `protected_paths` makes it (and `--alerts`/`--events`) absolute itself —
    // see that function's doc for why a relative path here would otherwise end up
    // silently unwatched.
    let config_path = config::discover(cli.config.as_deref())?.path;

    // Init the logger with the level from the config file. `cfg.log.level` is
    // validated at load-time to be one of trace/debug/info/warn/error.
    // The `RUST_LOG` env variable still overrides this — matches the operator-
    // familiar pattern for ad-hoc debug (`RUST_LOG=debug agent run` doesn't
    // need a file edit). `init()` also installs the `log` bridge, so records
    // from aya-log and other `log`-facade dependencies land in the same subscriber.
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new(cfg.log.level.as_str())),
        )
        .init();
    tracing::debug!(
        "loaded configuration (schema_version={}, log.level={}, server={})",
        cfg.schema_version,
        cfg.log.level,
        cfg.server.control_plane_url
    );

    let mut exit_code = std::process::ExitCode::SUCCESS;
    let result = match cli.command {
        Command::Status => commands::cmd_status(),
        Command::Run {
            alerts,
            events,
            enable_kill,
            alert_details,
            enable_quarantine,
            enable_tls_capture,
            enable_readline_capture,
            enable_dns_capture,
            server,
            standalone,
            tls,
            content_dir,
        } => {
            let endpoint = (!standalone).then(|| tls.resolve(server, &cfg.server));
            let content_dir =
                content_dir.unwrap_or_else(|| content::default_content_dir(&cfg.storage.state_dir));
            // Off by default is enforced here, in the composition root: the installed service
            // (watchdog → `agent run --alerts <path>`) passes no flags, so `response` is whatever
            // a signed, verified policy document says — and nothing if there is none. The hand-start
            // flags stay an override, combined per action by OR, never able to switch each other
            // off. See `docs/response.md`, "Why it is built this way".
            let policy_load =
                delivery::response_policy::load(cfg.response.policy_path.as_deref(), &config_path);
            let cli_flags = policy::ResponsePolicy {
                kill_enabled: enable_kill,
                quarantine_enabled: enable_quarantine,
                isolate_enabled: false,
            };
            let response = delivery::response_policy::combine(cli_flags, policy_load.policy);
            commands::cmd_run(commands::RunOptions {
                alerts: &alerts,
                events: events.as_deref(),
                storage: &cfg.storage,
                alert_details,
                response,
                response_provenance: policy_load.provenance,
                enable_tls_capture,
                enable_readline_capture,
                enable_dns_capture,
                server: endpoint.as_ref().map(|endpoint| upload::ControlPlane {
                    endpoint,
                    offline_fallback: cfg.server.offline_fallback,
                }),
                ipc_endpoint: &cfg.ipc.endpoint,
                log_sources: &cfg.logs.sources,
                deception: &cfg.deception,
                detection: &cfg.detection,
                content_dir: &content_dir,
                config_path: &config_path,
            })
        }
        Command::CaptureBaseline { output } => commands::cmd_capture_baseline(&output),
        Command::CaptureEvents { output } => commands::cmd_capture_events(&output),
        Command::CheckContentManifest {
            server,
            ring,
            tls,
            state,
        } => content::cmd_check_content_manifest(
            &tls.resolve(Some(server), &cfg.server),
            &ring,
            &cfg.storage.state_dir,
            &state,
        ),
        Command::ApplyContentManifest {
            server,
            ring,
            tls,
            content_dir,
            state,
            test_key,
        } => {
            // Before any path, config or network work, as for `apply-release`.
            trust::ensure_content_key_trusted(&cfg.storage.state_dir, test_key.acknowledged())?;
            let (content_dir, state) =
                content::resolve_content_paths(&cfg.storage.state_dir, content_dir, state)?;
            let ring = content::resolve_ring(ring, &cfg.updates)?;
            let endpoint = tls.resolve(server, &cfg.server);
            let outcome = content::cmd_apply_content_manifest(
                &endpoint,
                &ring,
                &content_dir,
                &cfg.storage.state_dir,
                &state,
                &cfg.ipc.endpoint,
            )?;
            if outcome == content::ApplyOutcome::RingHalted {
                exit_code = std::process::ExitCode::from(apply_exit_status(outcome) as u8);
            }
            Ok(())
        }
        Command::ApplyKeyRotation {
            file,
            server,
            tls,
            test_key,
        } => {
            let endpoint = tls.resolve(server, &cfg.server);
            let source = match &file {
                Some(path) => rotation::Source::File(path),
                None => rotation::Source::Server(&endpoint),
            };
            rotation::cmd_apply_key_rotation(
                &source,
                &cfg.storage.state_dir,
                test_key.acknowledged(),
            )
            .map(|_| ())
        }
        Command::Replay {
            events,
            alerts,
            cases,
            content_dir,
            model_root,
        } => pipeline::replay::cmd_replay(&events, &alerts, &cases, &content_dir, &model_root).map(
            |summary| {
                eprintln!(
                    "replay: {} events ({} lines skipped), {} cases written to {}",
                    summary.events,
                    summary.skipped_lines,
                    summary.cases,
                    cases.display()
                );
            },
        ),
        Command::MlFeatures { .. } => unreachable!("handled before the configuration is read"),
        Command::Quarantine { alerts, action } => match action {
            QuarantineAction::List => pipeline::quarantine_cmd::cmd_quarantine_list(
                &alerts,
                &mut std::io::stdout().lock(),
            ),
            QuarantineAction::Restore { sha256 } => {
                pipeline::quarantine_cmd::cmd_quarantine_restore(&alerts, &sha256)
            }
        },
        Command::ApplyRelease {
            server,
            tls,
            no_restart,
            test_key,
        } => cmd_apply_release(
            &tls.resolve(Some(server), &cfg.server),
            &cfg.storage.state_dir,
            !no_restart,
            test_key.acknowledged(),
        ),
    };
    result?;
    Ok(exit_code)
}

fn apply_exit_status(outcome: content::ApplyOutcome) -> i32 {
    if outcome == content::ApplyOutcome::RingHalted {
        content::EXIT_RING_HALTED
    } else {
        0
    }
}

#[cfg(test)]
mod exit_code_tests {
    use super::*;

    #[test]
    fn a_halted_content_ring_returns_exit_status_75() {
        assert_eq!(apply_exit_status(content::ApplyOutcome::RingHalted), 75);
        assert_eq!(apply_exit_status(content::ApplyOutcome::Done), 0);
    }
}

#[cfg(test)]
mod cli_tests {
    use clap::error::ErrorKind;

    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("agent").chain(args.iter().copied()))
    }

    fn rejection(args: &[&str]) -> ErrorKind {
        match parse(args) {
            Ok(_) => panic!("{args:?} parsed"),
            Err(error) => error.kind(),
        }
    }

    const ENDPOINT_FLAGS: [&str; 8] = [
        "--server",
        "https://cp.example",
        "--cert",
        "/pki/c.crt",
        "--key",
        "/pki/c.key",
        "--ca-cert",
        "/pki/ca.pem",
    ];

    fn with_endpoint_flags<'a>(leading: &[&'a str]) -> Vec<&'a str> {
        leading.iter().copied().chain(ENDPOINT_FLAGS).collect()
    }

    #[test]
    fn every_control_plane_subcommand_takes_the_four_endpoint_flags() {
        for leading in [
            &["run"][..],
            &["check-content-manifest", "--ring", "prod"],
            &["apply-content-manifest"],
            &["apply-release"],
            &["apply-key-rotation"],
        ] {
            let args = with_endpoint_flags(leading);
            assert!(parse(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn check_content_manifest_and_apply_release_require_a_server() {
        assert_eq!(
            rejection(&["check-content-manifest", "--ring", "prod"]),
            ErrorKind::MissingRequiredArgument
        );
        assert_eq!(
            rejection(&["apply-release"]),
            ErrorKind::MissingRequiredArgument
        );
    }

    #[test]
    fn the_other_control_plane_subcommands_fall_back_to_the_configured_server() {
        for args in [
            &["run"][..],
            &["apply-content-manifest"],
            &["apply-key-rotation"],
        ] {
            assert!(parse(args).is_ok(), "{args:?}");
        }
    }

    /// The content and rotation subcommands once took one half and paired it with the configured
    /// other half, while `run` and `apply-release` refused it: one rule now, on every subcommand.
    #[test]
    fn every_subcommand_refuses_a_certificate_without_its_key_and_the_reverse() {
        for leading in [
            &["run", "--server", "https://cp.example"][..],
            &["apply-release", "--server", "https://cp.example"],
            &[
                "check-content-manifest",
                "--server",
                "https://cp.example",
                "--ring",
                "prod",
            ],
            &["apply-content-manifest"],
            &["apply-key-rotation"],
        ] {
            for flag in [["--cert", "/pki/c.crt"], ["--key", "/pki/c.key"]] {
                let args: Vec<&str> = leading.iter().copied().chain(flag).collect();
                assert_eq!(
                    rejection(&args),
                    ErrorKind::MissingRequiredArgument,
                    "{args:?}"
                );
            }
            let both = [["--cert", "/pki/c.crt"], ["--key", "/pki/c.key"]].concat();
            let args: Vec<&str> = leading.iter().copied().chain(both).collect();
            assert!(parse(&args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn run_refuses_a_server_when_standalone() {
        assert_eq!(
            rejection(&["run", "--standalone", "--server", "https://cp.example"]),
            ErrorKind::ArgumentConflict
        );
    }

    #[test]
    fn a_rotation_file_excludes_the_server_and_the_client_certificate_but_not_the_ca() {
        for flag in [
            ["--server", "https://cp.example"],
            ["--cert", "/pki/c.crt"],
            ["--key", "/pki/c.key"],
        ] {
            let args: Vec<&str> = ["apply-key-rotation", "--file", "rotation.json"]
                .into_iter()
                .chain(flag)
                .collect();
            assert_eq!(rejection(&args), ErrorKind::ArgumentConflict, "{args:?}");
        }
        assert!(
            parse(&[
                "apply-key-rotation",
                "--file",
                "rotation.json",
                "--ca-cert",
                "/pki/ca.pem"
            ])
            .is_ok()
        );
    }

    #[cfg(feature = "test-key")]
    #[test]
    fn the_signed_manifest_subcommands_take_the_test_key_acknowledgement() {
        for args in [
            &["apply-content-manifest", "--allow-test-key"][..],
            &[
                "apply-release",
                "--server",
                "https://cp.example",
                "--allow-test-key",
            ],
            &["apply-key-rotation", "--allow-test-key"],
        ] {
            assert!(parse(args).is_ok(), "{args:?}");
        }
    }

    #[test]
    fn the_cli_definition_is_consistent() {
        use clap::CommandFactory as _;
        Cli::command().debug_assert();
    }
}

/// `agent ml-features`: the extractors of the `ml` crate behind a pipe, for the training.
fn run_ml_features(kind: MlFeaturesKind) -> anyhow::Result<()> {
    use std::io::{BufReader, BufWriter, Write};
    let mut out = BufWriter::new(std::io::stdout().lock());
    match kind {
        MlFeaturesKind::Cmdline => {
            ml::export::cmdline_vectors(std::io::stdin().lock(), &mut out)?;
        }
        MlFeaturesKind::Names => {
            serde_json::to_writer_pretty(&mut out, &ml::export::names())?;
            writeln!(out)?;
        }
        MlFeaturesKind::Lineage => {
            ml::export::lineage_vectors(std::io::stdin().lock(), &mut out)?;
        }
        MlFeaturesKind::Rarity { snapshots } => {
            let file = std::fs::File::open(&snapshots)
                .map_err(|e| anyhow::anyhow!("{}: {e}", snapshots.display()))?;
            ml::export::rarity_vectors(BufReader::new(file), std::io::stdin().lock(), &mut out)?;
        }
        MlFeaturesKind::Incarnations {
            events,
            window,
            min_events,
            require_exec,
        } => {
            let window = window.map(seconds).transpose()?;
            let summary = ml::export::incarnation_records(
                open_capture(&events)?,
                &mut out,
                ml::export::IncarnationOptions {
                    window,
                    min_events,
                    require_exec,
                },
            )?;
            eprintln!(
                "ml-features: {} events ({} modeled, {} lines skipped) -> {} records",
                summary.events, summary.modeled, summary.skipped_lines, summary.records
            );
        }
        MlFeaturesKind::Behavior { events, window } => {
            let summary = pipeline::ml_export::behavior_vectors(
                open_capture(&events)?,
                &mut out,
                seconds(window)?,
            )?;
            eprintln!(
                "ml-features: {} events ({} used, {} lines skipped) -> {} processes",
                summary.events, summary.used, summary.skipped_lines, summary.pids
            );
        }
        MlFeaturesKind::Snapshots {
            events,
            window,
            min_events,
            connect_instants,
            regular_instants,
        } => {
            let summary = ml::export::correlation_snapshots(
                open_capture(&events)?,
                &mut out,
                &ml::export::SnapshotOptions {
                    window: seconds(window)?,
                    min_events,
                    connect_instants,
                    regular_instants,
                },
            )?;
            eprintln!(
                "ml-features: {} events ({} modeled, {} lines skipped) -> {} vectors of {} incarnations",
                summary.events,
                summary.modeled,
                summary.skipped_lines,
                summary.vectors,
                summary.incarnations
            );
        }
        MlFeaturesKind::SnapshotsV2 {
            events,
            window,
            min_events,
            connect_instants,
            regular_instants,
        } => {
            let summary = ml::export::correlation_snapshots_v2(
                open_capture(&events)?,
                &mut out,
                &ml::export::SnapshotOptions {
                    window: seconds(window)?,
                    min_events,
                    connect_instants,
                    regular_instants,
                },
            )?;
            eprintln!(
                "ml-features: {} events ({} modeled, {} lines skipped) -> {} v2 vectors of {} incarnations",
                summary.events,
                summary.modeled,
                summary.skipped_lines,
                summary.vectors,
                summary.incarnations
            );
        }
        MlFeaturesKind::Correlation {
            events,
            window,
            min_events,
        } => {
            let summary = ml::export::correlation_vectors(
                open_capture(&events)?,
                &mut out,
                seconds(window)?,
                min_events,
            )?;
            eprintln!(
                "ml-features: {} events ({} modeled, {} lines skipped) -> {} vectors",
                summary.events, summary.modeled, summary.skipped_lines, summary.vectors
            );
        }
    }
    out.flush()?;
    Ok(())
}

/// A number of seconds from the command line, as a duration.
fn seconds(value: f64) -> anyhow::Result<std::time::Duration> {
    anyhow::ensure!(
        value.is_finite() && value >= 0.0,
        "a window is a number of seconds, 0 or more"
    );
    Ok(std::time::Duration::from_secs_f64(value))
}

/// A capture file, buffered; the error names the file.
fn open_capture(path: &std::path::Path) -> anyhow::Result<std::io::BufReader<std::fs::File>> {
    let file = std::fs::File::open(path).map_err(|e| anyhow::anyhow!("{}: {e}", path.display()))?;
    Ok(std::io::BufReader::new(file))
}
