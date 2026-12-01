//! Per-platform implementations of the subcommands. All of the agent's
//! `cfg(target_os)` lives here — the sink stays platform-agnostic, and each
//! platform's commands live in their own module (same shape as the watchdog's
//! `service/` tree). On a platform without a wired sensor, the commands
//! compile and fail cleanly at runtime instead of breaking the workspace
//! build.

#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod common;
#[cfg(target_os = "linux")]
mod linux;
#[cfg(any(target_os = "linux", target_os = "macos", windows))]
mod localzone;
#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

/// Everything `cmd_run` needs, bundled so the function stays under clippy's
/// argument-count lint — `state_dir` (#30/#71, the updater base directory
/// `pipeline::integrity` reads the persisted release manifest from) was the eighth
/// positional parameter, past the seventh clippy already flags. Every platform's
/// `cmd_run` takes the same struct, even the ones that only use part of it — same
/// "accepted for parity, inert here" posture the individual fields already had.
pub(crate) struct RunOptions<'a> {
    pub(crate) alerts: &'a std::path::Path,
    pub(crate) events: Option<&'a std::path::Path>,
    // Read only by `linux::cmd_run` (integrity monitoring, response, uprobes
    // capture — all Linux-only mechanisms); `windows`/`macos::cmd_run` take the same
    // struct for CLI-signature parity and never read them, same "accepted, inert
    // here" posture the individual parameters had before this struct existed. A
    // struct field nothing reads is a dead-code finding on any target that isn't
    // Linux, unlike a bare unused fn parameter — hence the explicit allow.
    // The whole `[storage]` section rather than just `state_dir`: the upload spool's
    // cap (`spool_max_mb`, #604) travels with it. Every platform reads it for the
    // spool; only Linux also reads `state_dir` for the integrity monitor.
    pub(crate) storage: &'a config::StorageConfig,
    /// `run --alert-details` (#319): the whole alert message on stderr, not just
    /// its summary. Every platform reads it.
    pub(crate) alert_details: bool,
    /// The response policy to enforce: the per-action OR of the hand-start CLI flags and the
    /// signed policy document the installed service loads (`delivery::response_policy`, #25). Off
    /// by default — [`policy::ResponsePolicy::default()`] is observe-only. Read only by
    /// `linux::cmd_run`; the other platforms accept and ignore it (response is Linux-only).
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) response: policy::ResponsePolicy,
    /// Where `response` came from, for the start-up `RESPONSE-POLICY` audit line: a verified
    /// signed policy (version + signature id), no policy, or a rejected one and why.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) response_provenance: delivery::response_policy::Provenance,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) enable_tls_capture: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) enable_readline_capture: bool,
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) enable_dns_capture: bool,
    pub(crate) server: Option<delivery::upload::ControlPlane<'a>>,
    /// Where the local IPC control channel listens for `cli` (issue #388),
    /// from `cfg.ipc.endpoint`: a Unix socket path, or a Windows named pipe.
    pub(crate) ipc_endpoint: &'a str,
    /// Where `agent apply-content-manifest --content-dir` writes downloaded
    /// content (issue #30) — the detection sink loads Sigma/YARA rules from
    /// here, and `reload_content` re-reads from the same place, so the two
    /// commands always agree on one directory.
    pub(crate) content_dir: &'a std::path::Path,
    /// Service logs declared in `[logs]` (#478). Read only by
    /// `linux::cmd_run`; the other platforms accept and ignore it.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) log_sources: &'a [config::LogSourceConfig],
    /// Canary directories declared in `[deception]` (#81), planted by `common::plant_canaries`.
    pub(crate) deception: &'a config::DeceptionConfig,
    /// Host facts from `[detection]` (<https://github.com/synthaea-lab/agent/issues/17>), handed to the rules by `common::apply_detection`.
    pub(crate) detection: &'a config::DetectionConfig,
    /// The config path `config::discover` actually resolved at startup (issue #71):
    /// watched by `protected::protected_paths` as one more of the agent's own
    /// resources. Read only by `linux::cmd_run`, same posture as the other
    /// Linux-only fields above.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub(crate) config_path: &'a std::path::Path,
}

#[cfg(target_os = "linux")]
pub(crate) use linux::{cmd_capture_baseline, cmd_capture_events, cmd_run, cmd_status};
#[cfg(target_os = "macos")]
pub(crate) use macos::{cmd_capture_baseline, cmd_capture_events, cmd_run, cmd_status};
#[cfg(windows)]
pub(crate) use windows::{cmd_capture_baseline, cmd_capture_events, cmd_run, cmd_status};

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
const UNSUPPORTED_PLATFORM: &str = "no sensor is wired for this platform — Linux (eBPF), Windows (ETW), and macOS \
     (EndpointSecurity) are live. This build is for development only (cargo check/test).";

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn cmd_status() -> anyhow::Result<()> {
    anyhow::bail!(UNSUPPORTED_PLATFORM)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn cmd_run(_opts: RunOptions) -> anyhow::Result<()> {
    anyhow::bail!(UNSUPPORTED_PLATFORM)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn cmd_capture_events(_output: &std::path::Path) -> anyhow::Result<()> {
    anyhow::bail!(UNSUPPORTED_PLATFORM)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(crate) fn cmd_capture_baseline(_output: &std::path::Path) -> anyhow::Result<()> {
    anyhow::bail!(UNSUPPORTED_PLATFORM)
}
