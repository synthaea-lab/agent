//! # cli
//!
//! The admin command-line tool for the endpoint: status, sensor health,
//! recent detections, policy version, and policy-gated actions. A pure
//! client of the agent over `ipc`, exactly like the endpoint UI — it
//! holds no privileges of its own and works on headless hosts where no
//! UI ships.
//!
//! Three families of subcommands:
//!
//! - **`config`** — the local install configuration: `config init`
//!   writes the committed default template, `config check` / `config
//!   path` inspect it. No network involved. Cheap, always available.
//! - **`enroll`** — one HTTPS call to the control plane that enrols the
//!   host: it generates the keypair, presents a one-time token and a
//!   certificate-signing request, and writes the certificate the server
//!   issues to the `server.mtls_cert` / `server.mtls_key` paths. Run once
//!   per host, before starting the agent.
//! - **`status` / `health` / `detections` / `policy` / `suppress` /
//!   `unsuppress`** — IPC calls to
//!   the running agent, over the endpoint declared in the config
//!   (`config.ipc.endpoint`). Every one of these exits with a non-zero
//!   code and a copy-pasteable message if the agent is unreachable or
//!   refuses the connection.
//!
//! Every IPC subcommand accepts `--json`; the flag toggles between a
//! human-readable output (default, meant for terminal use) and a
//! single-line JSON dump (meant for scripts / structured pipelines).

use std::path::PathBuf;

use clap::{Args, Parser, Subcommand};

#[derive(Parser)]
#[command(
    name = "cli",
    about = "Admin command-line tool for the Synthaea agent",
    long_about = None,
)]
struct Cli {
    /// Path to the agent configuration file (TOML). Discovery order: this
    /// flag, then the `SYNTHAEA_CONFIG` env var, then the OS default path.
    #[arg(long, global = true, value_name = "PATH")]
    config: Option<PathBuf>,

    /// Emit output as one line of JSON instead of the human-readable
    /// default. Applies to every IPC subcommand (`status`, `health`,
    /// `detections`, `policy`, `suppress`, `unsuppress`); `config check` /
    /// `config path` ignore it.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Configuration subcommands. All of them go through `crates/config`;
    /// none of them read the file directly.
    Config {
        #[command(subcommand)]
        cmd: ConfigCmd,
    },

    /// Ask the running agent for its overall status: version, uptime
    /// bucket, pipeline health.
    Status,

    /// Ask the running agent for the current health of every attached
    /// sensor.
    Health,

    /// Ask the running agent for its most recent detections, oldest
    /// first.
    Detections {
        /// Maximum number of detections to return. The agent clamps
        /// beyond its own hard limit (see
        /// `ipc::RECENT_DETECTIONS_HARD_LIMIT`), so requesting a very
        /// high value is safe.
        #[arg(long, default_value = "20")]
        limit: u32,
    },

    /// Ask the running agent about the currently applied policy —
    /// schema/policy versions, signature verification state.
    Policy,

    /// Drop findings of one technique on one entity from the running agent's
    /// fused verdict (and so from escalation). The alert log still records
    /// every finding; `unsuppress` reverses this, and `status` lists what is
    /// suppressed. The entity is `<ppid>:<comm>` as printed in
    /// `RESPONSE-ESCALATE` lines.
    Suppress(SuppressionTarget),

    /// Lift a suppression made with `suppress`.
    Unsuppress(SuppressionTarget),

    /// Enrol this host with the control plane. Generates a keypair, presents a
    /// one-time enrollment token and a certificate-signing request to the
    /// server, and writes the certificate the server issues to the
    /// `server.mtls_cert` / `server.mtls_key` paths from `agent.toml`. Run once
    /// per host, before starting the agent; the server names the agent (the
    /// host does not choose its own identity).
    Enroll(EnrollArgs),
}

/// Arguments to `enroll`.
#[derive(Args, Debug, PartialEq, Eq)]
struct EnrollArgs {
    /// The one-time enrollment token an admin minted. If omitted, it is read
    /// from the `SYNTHAEA_ENROLL_TOKEN` environment variable, which keeps the
    /// secret out of the shell history and the process list.
    #[arg(long, value_name = "TOKEN")]
    token: Option<String>,

    /// A hostname to show in the console for this agent. Optional; the server
    /// stores it only for display.
    #[arg(long, value_name = "NAME")]
    hostname: Option<String>,

    /// Overwrite an existing certificate and key. Without it, `enroll` refuses
    /// to clobber the identity of an already-enrolled host.
    #[arg(long)]
    force: bool,
}

/// One technique on one entity: what `suppress` silences and `unsuppress` restores.
#[derive(Args, Debug, PartialEq, Eq)]
struct SuppressionTarget {
    /// Parent pid of the entity.
    ppid: u32,
    /// Command name of the entity.
    comm: String,
    /// Technique, e.g. `T1059.004`.
    technique: String,
}

/// Whether a suppression is being made or lifted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SuppressionChange {
    Suppress,
    Lift,
}

impl SuppressionChange {
    /// The human-readable answer: the agent says whether anything changed, so re-running
    /// either command is safe and says so.
    fn outcome_line(self, target: &SuppressionTarget, changed: bool) -> String {
        let SuppressionTarget {
            ppid,
            comm,
            technique,
        } = target;
        match (self, changed) {
            (Self::Suppress, true) => format!("suppressed {technique} on {ppid}:{comm}"),
            (Self::Suppress, false) => {
                format!("{technique} on {ppid}:{comm} already suppressed; nothing changed")
            }
            (Self::Lift, true) => format!("lifted suppression of {technique} on {ppid}:{comm}"),
            (Self::Lift, false) => {
                format!("{technique} on {ppid}:{comm} was not suppressed; nothing changed")
            }
        }
    }
}

#[derive(Subcommand)]
enum ConfigCmd {
    /// Write the committed default template to the path the discovery
    /// order resolves (`--config`, then `SYNTHAEA_CONFIG`, then the OS
    /// default), creating missing parent directories. Refuses to replace
    /// an existing file unless `--force` is given. The template's
    /// `# CHANGE ME` values must be filled in before the agent can reach a
    /// control plane; `config check` validates the result.
    Init {
        /// Replace an existing file at the target path.
        #[arg(long)]
        force: bool,
    },

    /// Discover, load, validate, and print a compact summary of the
    /// effective configuration. Fails with a copy-pasteable error if the
    /// discovery step finds no file or the file fails validation.
    Check,

    /// Print the path the discovery order picked, without reading the file.
    /// Useful in shell scripts and CI: `cli config path && cp $(cli config
    /// path) /tmp/backup.toml`. Exits 0 if a path is resolved (even when
    /// the file itself does not exist yet); the `Check` subcommand is the
    /// one that requires the file to be readable and valid.
    Path,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Command::Config { cmd } => match cmd {
            ConfigCmd::Init { force } => cmd_config_init(cli.config.as_deref(), force),
            ConfigCmd::Check => cmd_config_check(cli.config.as_deref()),
            ConfigCmd::Path => cmd_config_path(cli.config.as_deref()),
        },
        Command::Status => cmd_status(cli.config.as_deref(), cli.json).await,
        Command::Health => cmd_health(cli.config.as_deref(), cli.json).await,
        Command::Detections { limit } => {
            cmd_detections(cli.config.as_deref(), cli.json, limit).await
        }
        Command::Policy => cmd_policy(cli.config.as_deref(), cli.json).await,
        Command::Suppress(target) => {
            cmd_suppression(
                cli.config.as_deref(),
                cli.json,
                SuppressionChange::Suppress,
                &target,
            )
            .await
        }
        Command::Unsuppress(target) => {
            cmd_suppression(
                cli.config.as_deref(),
                cli.json,
                SuppressionChange::Lift,
                &target,
            )
            .await
        }
        Command::Enroll(args) => cmd_enroll(cli.config.as_deref(), &args),
    }
}

// ── `config` family — local, sync ────────────────────────────────────────

fn cmd_config_init(cli_arg: Option<&std::path::Path>, force: bool) -> anyhow::Result<()> {
    let d = config::discover(cli_arg)?;
    config::write_default_template(&d.path, force)?;
    println!("Wrote the default configuration to {}.", d.path.display());
    println!("Next: fill in every value marked `# CHANGE ME`, then run `cli config check`.");
    Ok(())
}

fn cmd_config_check(cli_arg: Option<&std::path::Path>) -> anyhow::Result<()> {
    let cfg = config::load(cli_arg)?;
    println!("OK: configuration loaded and validated.");
    println!("  schema_version           = {}", cfg.schema_version);
    println!(
        "  server.control_plane_url = {}",
        cfg.server.control_plane_url
    );
    println!(
        "  server.offline_fallback  = {}",
        cfg.server.offline_fallback
    );
    println!("  log.dir                  = {}", cfg.log.dir.display());
    println!("  log.level                = {}", cfg.log.level);
    println!("  log.max_mb               = {}", cfg.log.max_mb);
    println!(
        "  storage.state_dir        = {}",
        cfg.storage.state_dir.display()
    );
    println!("  storage.spool_max_mb     = {}", cfg.storage.spool_max_mb);
    println!("  ipc.endpoint             = {}", cfg.ipc.endpoint);
    println!(
        "  resources.worker_threads = {}",
        cfg.resources.worker_threads
    );
    Ok(())
}

fn cmd_config_path(cli_arg: Option<&std::path::Path>) -> anyhow::Result<()> {
    let d = config::discover(cli_arg)?;
    println!("{}", d.path.display());
    Ok(())
}

// ── `enroll` — local, sync: one HTTPS call to the control plane ───────────

fn cmd_enroll(cli_arg: Option<&std::path::Path>, args: &EnrollArgs) -> anyhow::Result<()> {
    let cfg = config::load(cli_arg)?;
    let token = resolve_enrollment_token(args)?;

    let cert_path = &cfg.server.mtls_cert;
    let key_path = &cfg.server.mtls_key;
    if !args.force {
        for path in [cert_path, key_path] {
            if path.exists() {
                anyhow::bail!(
                    "{} already exists; this host looks enrolled. Re-run with --force to replace its identity.",
                    path.display()
                );
            }
        }
    }

    let mut transport_config =
        transport::TransportConfig::new(cfg.server.control_plane_url.clone());
    if let Some(ca_cert) = &cfg.server.ca_cert {
        transport_config = transport_config.with_ca_cert(ca_cert.clone());
    }
    let client = transport::TransportClient::new(transport_config)?;

    let material = transport::generate_enrollment_key_material()?;
    let response = client.enroll(
        &token,
        &material.csr_pem,
        args.hostname.as_deref(),
        Some(env!("CARGO_PKG_VERSION")),
    )?;

    // The key is written first, 0600: if the certificate write fails, the host still holds the key
    // its enrolled identity depends on. The server's `caCertificatePem` is the enrollment CA that
    // signs client certificates, not the server-TLS CA in `server.ca_cert`, so it is not written
    // there — the agent presents its certificate and key, and nginx verifies against its own copy.
    write_private_key(key_path, &material.private_key_pem)?;
    write_certificate(cert_path, &response.certificate_pem)?;
    // The identity is already in place, so a tenant record that cannot be written is a warning,
    // not a failed enrolment: the host just runs unpinned, as one enrolled before the field.
    // `None` clears what a previous enrolment left, so a re-enrolled host never pins to its old tenant.
    if let Err(e) =
        config::tenant::write_tenant_id(&cfg.storage.state_dir, response.tenant_id.as_deref())
    {
        eprintln!(
            "warning: cannot record the tenant in {}: {e}; ML threshold manifests will not be pinned to a tenant on this host",
            config::tenant::tenant_id_path(&cfg.storage.state_dir).display()
        );
    }

    println!(
        "Enrolled as {} (agent {}) in ring {}.",
        response.enrollment_id, response.agent_id, response.ring
    );
    if let Some(tenant_id) = &response.tenant_id {
        println!("Tenant {tenant_id}.");
    }
    println!("Certificate valid until {}.", response.not_after);
    println!("  key  -> {}", key_path.display());
    println!("  cert -> {}", cert_path.display());
    println!("Start the agent to connect; it will present this certificate.");
    Ok(())
}

/// The enrollment token from `--token`, else `SYNTHAEA_ENROLL_TOKEN`. A missing token is a
/// copy-pasteable error, not a prompt: enrol runs unattended in provisioning scripts.
fn resolve_enrollment_token(args: &EnrollArgs) -> anyhow::Result<String> {
    if let Some(token) = &args.token {
        return Ok(token.clone());
    }
    std::env::var("SYNTHAEA_ENROLL_TOKEN").map_err(|_| {
        anyhow::anyhow!("no enrollment token: pass --token <TOKEN> or set SYNTHAEA_ENROLL_TOKEN")
    })
}

/// Writes the private key, owner-read/write only on Unix, creating parent directories. The key is
/// the host's credential, so its mode is set at creation, never widened by a later `chmod`.
fn write_private_key(path: &std::path::Path, pem: &str) -> anyhow::Result<()> {
    create_parent_dirs(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(path)
            .map_err(|e| anyhow::anyhow!("cannot write the key {}: {e}", path.display()))?;
        use std::io::Write;
        file.write_all(pem.as_bytes())
            .map_err(|e| anyhow::anyhow!("cannot write the key {}: {e}", path.display()))?;
    }
    #[cfg(not(unix))]
    {
        std::fs::write(path, pem)
            .map_err(|e| anyhow::anyhow!("cannot write the key {}: {e}", path.display()))?;
    }
    Ok(())
}

/// Writes the certificate, creating parent directories. The certificate is not secret.
fn write_certificate(path: &std::path::Path, pem: &str) -> anyhow::Result<()> {
    create_parent_dirs(path)?;
    std::fs::write(path, pem)
        .map_err(|e| anyhow::anyhow!("cannot write the certificate {}: {e}", path.display()))
}

fn create_parent_dirs(path: &std::path::Path) -> anyhow::Result<()> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent).map_err(|e| {
            anyhow::anyhow!("cannot create the directory {}: {e}", parent.display())
        })?;
    }
    Ok(())
}

// ── IPC family — async, one connection per invocation ────────────────────

/// Connect to the running agent using the endpoint from
/// `config.ipc.endpoint`. Every IPC subcommand goes through this so
/// there is exactly one place where "read config → open ipc client"
/// lives, and the error surface is uniform.
async fn ipc_client(cli_arg: Option<&std::path::Path>) -> anyhow::Result<ipc::Client> {
    let cfg = config::load(cli_arg)?;
    let client = ipc::Client::connect(&cfg.ipc.endpoint, "cli")
        .await
        .map_err(anyhow::Error::new)?;
    Ok(client)
}

async fn cmd_status(cli_arg: Option<&std::path::Path>, json: bool) -> anyhow::Result<()> {
    let mut client = ipc_client(cli_arg).await?;
    let s = client.status().await.map_err(anyhow::Error::new)?;
    if json {
        println!("{}", serde_json::to_string(&s)?);
    } else {
        println!("agent version    : {}", s.agent_version);
        println!("started at (ns)  : {}", s.started_at_ns);
        println!(
            "pipeline healthy : {}",
            if s.pipeline_healthy { "yes" } else { "no" }
        );
        if s.suppressions.is_empty() {
            println!("suppressions     : (none)");
        } else {
            println!("suppressions     :");
            for m in &s.suppressions {
                println!("  {}:{}  {}", m.ppid, m.comm, m.technique);
            }
        }
    }
    Ok(())
}

/// `suppress` and `unsuppress`: one request, one answer that says whether anything changed.
async fn cmd_suppression(
    cli_arg: Option<&std::path::Path>,
    json: bool,
    change: SuppressionChange,
    target: &SuppressionTarget,
) -> anyhow::Result<()> {
    let mut client = ipc_client(cli_arg).await?;
    let SuppressionTarget {
        ppid,
        comm,
        technique,
    } = target;
    let reply = match change {
        SuppressionChange::Suppress => client.suppress_verdict(*ppid, comm, technique).await,
        SuppressionChange::Lift => client.unsuppress_verdict(*ppid, comm, technique).await,
    }
    .map_err(anyhow::Error::new)?;
    if json {
        println!("{}", serde_json::to_string(&reply)?);
    } else {
        println!("{}", change.outcome_line(target, reply.changed));
    }
    Ok(())
}

async fn cmd_health(cli_arg: Option<&std::path::Path>, json: bool) -> anyhow::Result<()> {
    let mut client = ipc_client(cli_arg).await?;
    let h = client.sensor_health().await.map_err(anyhow::Error::new)?;
    if json {
        println!("{}", serde_json::to_string(&h)?);
    } else if h.sensors.is_empty() {
        println!("no sensors attached (stub agent, or fresh install).");
    } else {
        println!("{:<40} {:<8} last heartbeat (ns)", "sensor", "state");
        println!("{}", "-".repeat(75));
        for s in &h.sensors {
            let state = match s.state {
                ipc::SensorState::Up => "up",
                ipc::SensorState::Silent => "silent",
                ipc::SensorState::Failed => "failed",
            };
            let hb = s
                .last_heartbeat_ns
                .map(|n| n.to_string())
                .unwrap_or_else(|| "(never)".to_string());
            println!("{:<40} {:<8} {}", s.name, state, hb);
        }
    }
    Ok(())
}

async fn cmd_detections(
    cli_arg: Option<&std::path::Path>,
    json: bool,
    limit: u32,
) -> anyhow::Result<()> {
    let mut client = ipc_client(cli_arg).await?;
    let r = client
        .recent_detections(limit)
        .await
        .map_err(anyhow::Error::new)?;
    if json {
        println!("{}", serde_json::to_string(&r)?);
    } else if r.detections.is_empty() {
        println!("no recent detections.");
    } else {
        println!("{:<24} {:<32} summary", "emitted at (ns)", "source");
        println!("{}", "-".repeat(90));
        for d in &r.detections {
            println!("{:<24} {:<32} {}", d.emitted_at_ns, d.source, d.summary);
        }
    }
    Ok(())
}

async fn cmd_policy(cli_arg: Option<&std::path::Path>, json: bool) -> anyhow::Result<()> {
    let mut client = ipc_client(cli_arg).await?;
    let p = client.policy_version().await.map_err(anyhow::Error::new)?;
    if json {
        println!("{}", serde_json::to_string(&p)?);
    } else {
        println!("schema_version     : {}", p.schema_version);
        println!(
            "policy_version     : {}",
            p.policy_version
                .map(|v| v.to_string())
                .unwrap_or_else(|| "(none applied yet)".to_string())
        );
        println!(
            "signature_verified : {}",
            match p.signature_verified {
                Some(true) => "yes",
                Some(false) => "no (dev / warn-only mode)",
                None => "(no policy applied yet)",
            }
        );
        println!(
            "issued_at (ns)     : {}",
            p.issued_at_ns
                .map(|n| n.to_string())
                .unwrap_or_else(|| "(none)".to_string())
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests;
