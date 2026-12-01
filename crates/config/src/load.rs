//! End-to-end config loading: discover, read, parse, validate, override.
//!
//! `load` is the entry point every binary calls. `load_from` is the same
//! flow with the discovery step short-circuited by an explicit path, which
//! `cli config validate` (issue #27, deferred) and integration tests use.
//!
//! `apply_env_overrides` is a separate step from parsing so failures produce
//! a distinct error variant ([`ConfigError::EnvOverrideParse`]) and so
//! operators can call `SYNTHAEA_LOG_LEVEL=debug agent --dry-run` without
//! editing the file to try a different value.

use std::path::{Path, PathBuf};

use crate::{
    discovery::{DiscoverySource, discover},
    error::ConfigError,
    schema::{
        AgentConfig, CONTENT_RINGS, DeceptionConfig, DetectionConfig, IpcConfig, LogConfig,
        LogsConfig, MAX_CANARY_ALLOW_EXES, MAX_CANARY_DIRS, MAX_LOG_SOURCES,
        MAX_ODD_HOUR_EXEMPT_ACCOUNTS, SCHEMA_VERSION, ServerConfig, StorageConfig, UpdatesConfig,
    },
};

/// Perform the full discovery-and-load flow, then apply env overrides.
///
/// This is what `agent`, `watchdog`, and `cli` call once at boot. See
/// [`crate::discover`] for the discovery order (`--config` > env > OS
/// default).
///
/// # Errors
///
/// Any of the [`ConfigError`] variants; each carries enough context for the
/// operator to know which layer failed and what to fix.
pub fn load(cli_arg: Option<&Path>) -> Result<AgentConfig, ConfigError> {
    let discovered = discover(cli_arg)?;
    // A missing file at the default location is `NotFound` — the operator
    // never picked this path, so we surface the whole discovery order for
    // them. A missing file at a caller-supplied `--config` path or a
    // caller-set env variable is `Io` — they were explicit, so silence
    // would hide a typo.
    if !discovered.path.exists() {
        return match discovered.source {
            DiscoverySource::DefaultOsPath => Err(ConfigError::NotFound {
                searched: vec![discovered.path],
            }),
            DiscoverySource::CliArg | DiscoverySource::EnvVar => Err(ConfigError::Io {
                path: discovered.path.clone(),
                source: std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    "no such file or directory",
                ),
            }),
        };
    }
    let mut cfg = load_from(&discovered.path)?;
    apply_env_overrides(&mut cfg, &discovered.path)?;
    Ok(cfg)
}

/// Read one file, parse it, and validate. Callers that already know which
/// path to read (integration tests, `cli config validate`) skip
/// [`crate::discover`] and call this directly.
///
/// Does NOT apply env overrides — [`apply_env_overrides`] is a separate
/// step so its own failures carry a distinct error variant.
///
/// # Errors
///
/// - [`ConfigError::Io`] when the file can't be read.
/// - [`ConfigError::Parse`] when the file isn't valid TOML for the current
///   [`AgentConfig`] shape.
/// - [`ConfigError::SchemaVersionMismatch`] when the file's
///   `schema_version` doesn't match [`SCHEMA_VERSION`].
/// - [`ConfigError::Invalid`] on a semantic check the deserializer can't
///   enforce.
pub fn load_from(path: &Path) -> Result<AgentConfig, ConfigError> {
    let raw = std::fs::read_to_string(path).map_err(|source| ConfigError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    parse_and_validate(&raw, path)
}

/// Parse an in-memory TOML string as an [`AgentConfig`] and validate it.
///
/// Kept as a separate step so tests can exercise validation without
/// touching disk. Not exported: callers use [`load_from`].
fn parse_and_validate(raw: &str, source_path: &Path) -> Result<AgentConfig, ConfigError> {
    // Check schema_version FIRST, via a minimal probe, before letting serde
    // attempt the full deserialize. Otherwise a v2 file with new required
    // fields would emit an obscure "missing field" error instead of the
    // explicit schema_version mismatch operators can act on.
    let probe: SchemaProbe = toml::from_str(raw).map_err(|source| ConfigError::Parse {
        path: source_path.to_path_buf(),
        source: Box::new(source),
    })?;
    if probe.schema_version != SCHEMA_VERSION {
        return Err(ConfigError::SchemaVersionMismatch {
            path: source_path.to_path_buf(),
            found: probe.schema_version,
            expected: SCHEMA_VERSION,
        });
    }

    validate_secret_references(raw, source_path)?;
    let cfg: AgentConfig = toml::from_str(raw).map_err(|source| ConfigError::Parse {
        path: source_path.to_path_buf(),
        source: Box::new(source),
    })?;
    validate_semantics(&cfg, source_path)?;
    Ok(cfg)
}

/// Dot-paths of every [`crate::SecretRef`] field in [`AgentConfig`].
const SECRET_FIELDS: &[&str] = &["server.mtls_passphrase"];

/// Rejects a malformed secret reference with a field-path-carrying
/// [`ConfigError::SecretInvalid`] before typed deserialization runs.
///
/// It runs on the raw TOML table rather than after deserialization because a
/// serde error cannot carry the field path (issue #281), and because the
/// `toml` crate's own error quotes the offending source line — which, for a
/// secret field, is the cleartext secret. An absent field is left to typed
/// deserialization, whose "missing field" error quotes nothing.
fn validate_secret_references(raw: &str, source_path: &Path) -> Result<(), ConfigError> {
    let document: toml::Table = toml::from_str(raw).map_err(|source| ConfigError::Parse {
        path: source_path.to_path_buf(),
        source: Box::new(source),
    })?;
    for field in SECRET_FIELDS {
        let Some(value) = lookup(&document, field) else {
            continue;
        };
        let parsed = value
            .as_str()
            .ok_or(crate::SecretRefError::NotAString)
            .and_then(crate::SecretRef::parse);
        if let Err(problem) = parsed {
            return Err(ConfigError::SecretInvalid {
                field: (*field).to_string(),
                problem,
                origin: source_path.display().to_string(),
            });
        }
    }
    Ok(())
}

/// The value at a dot-path in a TOML table, if every segment exists.
fn lookup<'a>(document: &'a toml::Table, dot_path: &str) -> Option<&'a toml::Value> {
    let mut segments = dot_path.split('.');
    let mut value = document.get(segments.next()?)?;
    for segment in segments {
        value = value.as_table()?.get(segment)?;
    }
    Some(value)
}

/// Minimal probe to read `schema_version` without deserializing the full
/// document. `#[serde(deny_unknown_fields)]` is deliberately absent so the
/// probe tolerates every other field in the file.
#[derive(serde::Deserialize)]
struct SchemaProbe {
    schema_version: u32,
}

/// Names that run whatever they are given: allowing one exempts every script and command
/// line it executes, so an attacker needs only to start their tool through it. Matched on the
/// file name, by exact name or by family prefix (`python3.12`, `perl5.38`). Not a complete
/// list, a guard against the obvious mistake; the operator still chooses what to trust.
///
/// `policy::service_main_path_is_trusted` keeps its own `SHELL_AND_INTERPRETER_NAMES`/`INTERPRETER_FAMILIES` pair for a
/// different question (the correlator's kill-gate provenance guard, #652/#755) —
/// `correlator` can't depend on this crate (dependency direction, `tools/check-deps.py`),
/// so it isn't shared. The two lists started identical but no longer are, because
/// over-matching is the safe direction here (allowing an interpreter name too eagerly
/// still only widens what an operator must explicitly opt into with `allow_exe`) and the
/// unsafe direction there (under-matching lets a real interpreter slip past the kill gate
/// as if it were a trusted daemon, review of #755, old-dov/SherlockOmss 2026-10-19):
/// `lua`/`tclsh` stay plain `EXACT` entries here, and `nodejs`/`phpdbg` need no entry at
/// all in this crate's list — `starts_with` already catches `nodejs` under the `node`
/// prefix, loosely enough that it does not matter it is not a version suffix. `policy`'s
/// `INTERPRETER_FAMILIES` match is stricter (prefix plus empty-or-version only), so `nodejs` and
/// `phpdbg` fit no prefix rule there and needed their own `SHELL_AND_INTERPRETER_NAMES` entries,
/// alongside version-tolerant `INTERPRETER_FAMILIES` entries (`php-cgi`, `pypy`) this list has no reason to
/// copy. Keep both covering the same universe of interpreters by hand; which entries are
/// exact vs. prefix-matched is allowed to differ between them.
fn is_interpreter(path: &Path) -> bool {
    const EXACT: &[&str] = &[
        "sh",
        "bash",
        "dash",
        "ash",
        "zsh",
        "ksh",
        "csh",
        "tcsh",
        "fish",
        "busybox",
        "env",
        "xargs",
        "find",
        "awk",
        "gawk",
        "mawk",
        "sed",
        "lua",
        "luajit",
        "tclsh",
        "wish",
        "expect",
        "gdb",
        "sudo",
        "su",
        "nsenter",
        "chroot",
        "pwsh",
        "powershell",
    ];
    const FAMILIES: &[&str] = &[
        "python", "perl", "ruby", "node", "php", "java", "bun", "deno",
    ];
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    let name = name.to_ascii_lowercase();
    EXACT.contains(&name.as_str()) || FAMILIES.iter().any(|family| name.starts_with(family))
}

/// Checks that a fully-deserialized [`AgentConfig`] carries semantically
/// valid values (URL shapes, non-zero budgets, log level enum).
///
/// Everything in here is a rule the type system alone can't enforce. The first
/// failing check wins, so the call order below is the order an operator sees
/// problems in: value checks section by section, then the absolute-path checks.
fn validate_semantics(cfg: &AgentConfig, source_path: &Path) -> Result<(), ConfigError> {
    let origin = source_path.display().to_string();
    let origin = origin.as_str();
    validate_server_url(&cfg.server, origin)?;
    validate_log(&cfg.log, origin)?;
    validate_storage(&cfg.storage, origin)?;
    validate_updates(&cfg.updates, origin)?;
    validate_logs(&cfg.logs, origin)?;
    validate_detection(&cfg.detection, origin)?;
    validate_deception(&cfg.deception, origin)?;
    validate_ipc(&cfg.ipc, origin)?;
    validate_absolute_paths(cfg, origin)
}

/// The [`ConfigError::Invalid`] every semantic check returns.
fn invalid(
    field: impl Into<String>,
    expected: impl Into<String>,
    value: impl Into<String>,
    origin: &str,
) -> ConfigError {
    ConfigError::Invalid {
        field: field.into(),
        expected: expected.into(),
        value: value.into(),
        origin: origin.to_string(),
    }
}

/// `server.control_plane_url` — non-empty `https://…`.
fn validate_server_url(server: &ServerConfig, origin: &str) -> Result<(), ConfigError> {
    if !server.control_plane_url.starts_with("https://") {
        return Err(invalid(
            "server.control_plane_url",
            "an `https://` URL",
            server.control_plane_url.as_str(),
            origin,
        ));
    }
    Ok(())
}

fn validate_log(log: &LogConfig, origin: &str) -> Result<(), ConfigError> {
    // log.level — one of the accepted enum values.
    let level_lower = log.level.to_ascii_lowercase();
    if !matches!(
        level_lower.as_str(),
        "trace" | "debug" | "info" | "warn" | "error"
    ) {
        return Err(invalid(
            "log.level",
            "one of `trace`, `debug`, `info`, `warn`, `error`",
            log.level.as_str(),
            origin,
        ));
    }

    // log.max_mb — zero is "no cap", explicitly refused per the field's own
    // documentation. Operators who want unbounded logging document that
    // choice in the config file with an explicit large value, not a `0`.
    if log.max_mb == 0 {
        return Err(invalid(
            "log.max_mb",
            "a positive integer (0 is not accepted; state the cap explicitly)",
            "0",
            origin,
        ));
    }
    Ok(())
}

/// `storage.spool_max_mb` — zero can't reserve any spool at boot, so it's
/// rejected. If disk spooling is genuinely unwanted, that's a future schema
/// addition (e.g. `spool.enabled = false`), not a zero-sized cap.
fn validate_storage(storage: &StorageConfig, origin: &str) -> Result<(), ConfigError> {
    if storage.spool_max_mb == 0 {
        return Err(invalid(
            "storage.spool_max_mb",
            "a positive integer",
            "0",
            origin,
        ));
    }
    Ok(())
}

/// `updates.ring` — a typo'd ring would otherwise surface as a server-side
/// 404 (or worse, a valid but unintended ring) at the first fetch.
fn validate_updates(updates: &UpdatesConfig, origin: &str) -> Result<(), ConfigError> {
    if let Some(ring) = &updates.ring
        && !CONTENT_RINGS.contains(&ring.as_str())
    {
        return Err(invalid(
            "updates.ring",
            format!("one of {}", CONTENT_RINGS.join(", ")),
            ring.as_str(),
            origin,
        ));
    }
    Ok(())
}

/// `logs.sources` — each one is a file the agent tails and a parser fed by
/// attacker-controlled text: a bounded, absolute, duplicate-free
/// list, so a typo fails at boot instead of silently reading nothing.
fn validate_logs(logs: &LogsConfig, origin: &str) -> Result<(), ConfigError> {
    if logs.sources.len() > MAX_LOG_SOURCES {
        return Err(invalid(
            "logs.sources",
            format!("at most {MAX_LOG_SOURCES} sources"),
            format!("{} sources", logs.sources.len()),
            origin,
        ));
    }
    for (i, source) in logs.sources.iter().enumerate() {
        if !source.path.is_absolute() {
            return Err(invalid(
                format!("logs.sources[{i}].path"),
                "an absolute filesystem path",
                source.path.display().to_string(),
                origin,
            ));
        }
        if logs.sources[..i].iter().any(|s| s.path == source.path) {
            return Err(invalid(
                format!("logs.sources[{i}].path"),
                "a path declared once (two parsers on one file would read it twice)",
                source.path.display().to_string(),
                origin,
            ));
        }
    }
    Ok(())
}

fn validate_detection(detection: &DetectionConfig, origin: &str) -> Result<(), ConfigError> {
    // detection.utc_offset_minutes — a typo (`2` for `120`, seconds for minutes) would put every
    // logon in the wrong hour, so it fails at boot instead of quietly mis-timing the rule.
    if let Some(minutes) = detection.utc_offset_minutes
        && !(-720..=840).contains(&minutes)
    {
        return Err(invalid(
            "detection.utc_offset_minutes",
            "minutes east of UTC, between -720 and 840",
            minutes.to_string(),
            origin,
        ));
    }

    // detection.work_hours — a typo would move the window the rule judges every logon by.
    if let Some([start, end]) = detection.work_hours
        && (start > 23 || end == 0 || end > 24 || start == end)
    {
        return Err(invalid(
            "detection.work_hours",
            "[start, end]: start 0 to 23, end 1 to 24, start different from end",
            format!("[{start}, {end}]"),
            origin,
        ));
    }

    validate_odd_hour_exempt_accounts(&detection.odd_hour_exempt_accounts, origin)
}

/// `detection.odd_hour_exempt_accounts` — bounded, and a blank or malformed entry would exempt
/// nothing (or, for a malformed SID, more than was written) while looking like it exempted
/// someone. The message names the first bad entry.
fn validate_odd_hour_exempt_accounts(exempt: &[String], origin: &str) -> Result<(), ConfigError> {
    let bad_entry = exempt
        .iter()
        .enumerate()
        .find_map(|(i, entry)| exempt_entry_problem(entry).map(|problem| (i, problem)));
    if exempt.len() > MAX_ODD_HOUR_EXEMPT_ACCOUNTS || bad_entry.is_some() {
        return Err(invalid(
            "detection.odd_hour_exempt_accounts",
            format!(
                "at most {MAX_ODD_HOUR_EXEMPT_ACCOUNTS} entries, each `NAME` or `NAME|SID` (a SID `S-1-...` or a prefix ending in `-*`), none blank or over 256 bytes"
            ),
            match bad_entry {
                Some((i, problem)) => format!("entry {i} ({:?}): {problem}", exempt[i]),
                None => format!("{} entries", exempt.len()),
            },
            origin,
        ));
    }
    Ok(())
}

fn validate_deception(deception: &DeceptionConfig, origin: &str) -> Result<(), ConfigError> {
    validate_canary_dirs(&deception.canary_dirs, origin)?;
    validate_canary_allow_exe(&deception.allow_exe, origin)
}

/// `deception.canary_dirs` — each one gets files written into it by the agent, so a
/// typo must fail at boot rather than plant under a relative path of the cwd.
fn validate_canary_dirs(canary_dirs: &[PathBuf], origin: &str) -> Result<(), ConfigError> {
    if canary_dirs.len() > MAX_CANARY_DIRS {
        return Err(invalid(
            "deception.canary_dirs",
            format!("at most {MAX_CANARY_DIRS} directories"),
            format!("{} directories", canary_dirs.len()),
            origin,
        ));
    }
    for (i, dir) in canary_dirs.iter().enumerate() {
        if !dir.is_absolute() {
            return Err(invalid(
                format!("deception.canary_dirs[{i}]"),
                "an absolute directory path",
                dir.display().to_string(),
                origin,
            ));
        }
        if canary_dirs[..i].contains(dir) {
            return Err(invalid(
                format!("deception.canary_dirs[{i}]"),
                "a directory listed once",
                dir.display().to_string(),
                origin,
            ));
        }
    }
    Ok(())
}

/// `deception.allow_exe` — matched against a resolved executable path, so a relative
/// entry could never match and would silently leave the canary noisy.
fn validate_canary_allow_exe(allow_exe: &[PathBuf], origin: &str) -> Result<(), ConfigError> {
    if allow_exe.len() > MAX_CANARY_ALLOW_EXES {
        return Err(invalid(
            "deception.allow_exe",
            format!("at most {MAX_CANARY_ALLOW_EXES} executables"),
            format!("{} executables", allow_exe.len()),
            origin,
        ));
    }
    for (i, exe) in allow_exe.iter().enumerate() {
        if is_interpreter(exe) {
            return Err(invalid(
                format!("deception.allow_exe[{i}]"),
                "a specific indexer or backup binary, not a shell, interpreter or launcher \
                 (every script it runs would be allowed to read the canaries)",
                exe.display().to_string(),
                origin,
            ));
        }
        if !exe.is_absolute() {
            return Err(invalid(
                format!("deception.allow_exe[{i}]"),
                "an absolute executable path",
                exe.display().to_string(),
                origin,
            ));
        }
    }
    Ok(())
}

/// `ipc.endpoint` — shape check per OS. On Windows the endpoint is a named
/// pipe (`\\.\pipe\...`), everywhere else it's an absolute filesystem path
/// (Unix domain socket).
fn validate_ipc(ipc: &IpcConfig, origin: &str) -> Result<(), ConfigError> {
    if ipc.endpoint.is_empty() {
        return Err(invalid(
            "ipc.endpoint",
            "a non-empty pipe name (Windows) or absolute socket path (Unix)",
            ipc.endpoint.as_str(),
            origin,
        ));
    }
    #[cfg(target_os = "windows")]
    {
        if !ipc.endpoint.starts_with(r"\\.\pipe\") {
            return Err(invalid(
                "ipc.endpoint",
                r"a Windows named pipe (`\\.\pipe\...`)",
                ipc.endpoint.as_str(),
                origin,
            ));
        }
    }
    #[cfg(not(target_os = "windows"))]
    {
        if !Path::new(&ipc.endpoint).is_absolute() {
            return Err(invalid(
                "ipc.endpoint",
                "an absolute filesystem path (Unix domain socket)",
                ipc.endpoint.as_str(),
                origin,
            ));
        }
    }
    Ok(())
}

/// `server.mtls_cert`, `server.mtls_key`, `server.ca_cert` (when given),
/// `storage.state_dir`, `log.dir` — absolute paths only. A relative path
/// resolves from the working directory of whichever binary reads the config,
/// which is different for `agent` (systemd) vs `cli` (user shell); an absolute
/// path is the only shared meaning.
fn validate_absolute_paths(cfg: &AgentConfig, origin: &str) -> Result<(), ConfigError> {
    let paths = [
        ("server.mtls_cert", Some(&cfg.server.mtls_cert)),
        ("server.mtls_key", Some(&cfg.server.mtls_key)),
        ("server.ca_cert", cfg.server.ca_cert.as_ref()),
        ("storage.state_dir", Some(&cfg.storage.state_dir)),
        ("log.dir", Some(&cfg.log.dir)),
        ("response.policy_path", cfg.response.policy_path.as_ref()),
    ];
    for (field, path) in paths {
        if let Some(path) = path
            && !path.is_absolute()
        {
            return Err(invalid(
                field,
                "an absolute filesystem path",
                path.display().to_string(),
                origin,
            ));
        }
    }
    Ok(())
}

/// Apply `SYNTHAEA_*` environment variable overrides to an already-parsed
/// config, then re-run semantic validation. Every override that doesn't
/// parse to the target field's type is a load failure — no silent skip.
///
/// The mapping is explicit (one match arm per overridable field) rather
/// than a generic `serde_env` walk so the set of overridable fields is
/// auditable in one place. Fields not listed here are NOT overridable via
/// env; that's intentional (a `SYNTHAEA_SERVER_MTLS_KEY=/tmp/bad` set on a
/// laptop should never redirect a production agent's key path).
///
/// `source_path` is only used to reconstruct the "where did this value
/// come from" tag in follow-up validation errors — for env-derived
/// failures, `EnvOverrideParse` is emitted directly with the variable
/// name, not the file path.
///
/// # Errors
///
/// - [`ConfigError::EnvOverrideParse`] when a variable is set but its
///   value doesn't parse to the target type.
/// - [`ConfigError::Invalid`] when a parsed override violates a semantic
///   rule (e.g. `SYNTHAEA_LOG_LEVEL=verbose`).
pub fn apply_env_overrides(cfg: &mut AgentConfig, source_path: &Path) -> Result<(), ConfigError> {
    if let Some(raw) = read_env("SYNTHAEA_SERVER_URL")? {
        cfg.server.control_plane_url = raw;
    }
    if let Some(raw) = read_env("SYNTHAEA_OFFLINE_FALLBACK")? {
        cfg.server.offline_fallback =
            parse_env_bool("SYNTHAEA_OFFLINE_FALLBACK", "server.offline_fallback", &raw)?;
    }
    if let Some(raw) = read_env("SYNTHAEA_LOG_LEVEL")? {
        cfg.log.level = raw;
    }
    if let Some(raw) = read_env("SYNTHAEA_LOG_MAX_MB")? {
        cfg.log.max_mb = parse_env_u64("SYNTHAEA_LOG_MAX_MB", "log.max_mb", &raw)?;
    }
    if let Some(raw) = read_env("SYNTHAEA_SPOOL_MAX_MB")? {
        cfg.storage.spool_max_mb =
            parse_env_u64("SYNTHAEA_SPOOL_MAX_MB", "storage.spool_max_mb", &raw)?;
    }
    if let Some(raw) = read_env("SYNTHAEA_IPC_ENDPOINT")? {
        cfg.ipc.endpoint = raw;
    }
    if let Some(raw) = read_env("SYNTHAEA_WORKER_THREADS")? {
        cfg.resources.worker_threads =
            parse_env_u32("SYNTHAEA_WORKER_THREADS", "resources.worker_threads", &raw)?;
    }
    validate_semantics(cfg, source_path)?;
    Ok(())
}

/// Read an env variable, treating an empty value as "not set" (consistent
/// with `discover`'s handling of `SYNTHAEA_CONFIG=`).
fn read_env(name: &str) -> Result<Option<String>, ConfigError> {
    match std::env::var(name) {
        Ok(v) if v.is_empty() => Ok(None),
        Ok(v) => Ok(Some(v)),
        Err(_) => Ok(None),
    }
}

fn parse_env_u64(env_var: &str, field: &str, raw: &str) -> Result<u64, ConfigError> {
    raw.parse::<u64>()
        .map_err(|_| ConfigError::EnvOverrideParse {
            env_var: env_var.to_string(),
            field: field.to_string(),
            expected: "a non-negative 64-bit integer".to_string(),
            value: raw.to_string(),
        })
}

fn parse_env_u32(env_var: &str, field: &str, raw: &str) -> Result<u32, ConfigError> {
    raw.parse::<u32>()
        .map_err(|_| ConfigError::EnvOverrideParse {
            env_var: env_var.to_string(),
            field: field.to_string(),
            expected: "a non-negative 32-bit integer".to_string(),
            value: raw.to_string(),
        })
}

fn parse_env_bool(env_var: &str, field: &str, raw: &str) -> Result<bool, ConfigError> {
    // Accept the operator-familiar spellings AND fail-fast on anything
    // else — the configuration design explicitly rules out TOML's own
    // `no`/`off`/`on`, so we don't accept them here either.
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(ConfigError::EnvOverrideParse {
            env_var: env_var.to_string(),
            field: field.to_string(),
            expected: "`true` or `false` (lowercase)".to_string(),
            value: raw.to_string(),
        }),
    }
}

/// Why an `odd_hour_exempt_accounts` entry is not valid, or `None`: `NAME` or `NAME|SID`, where
/// `SID` is `S-1-` then digits and dashes, or such a prefix ending in `-*`. The rules apply the
/// same grammar and drop an entry that fails it; refusing it here means a typo fails the load
/// instead of silently exempting nothing.
fn exempt_entry_problem(entry: &str) -> Option<&'static str> {
    let entry = entry.trim();
    if entry.is_empty() {
        return Some("blank");
    }
    if entry.len() > 256 {
        return Some("over 256 bytes");
    }
    let (name, sid) = entry.split_once('|')?;
    if name.trim().is_empty() {
        return Some("no account name before `|`");
    }
    let sid = sid.trim();
    let body = sid.strip_suffix("-*").unwrap_or(sid);
    let valid = body
        .strip_prefix("S-1-")
        .or_else(|| body.strip_prefix("s-1-"))
        .is_some_and(|rest| {
            !rest.is_empty()
                && !rest.starts_with('-')
                && !rest.ends_with('-')
                && !rest.contains("--")
                && rest.bytes().all(|b| b.is_ascii_digit() || b == b'-')
        });
    (!valid).then_some("the part after `|` is not a SID (`S-1-...`) or a prefix ending in `-*`")
}

#[cfg(test)]
mod tests {
    use std::{io::Write, path::PathBuf};

    use super::*;
    use crate::test_util::env_lock;

    // Absolute-path fixtures split per OS: `Path::is_absolute` on Windows
    // rejects Unix-style `/etc/…`, and the load-time validation checks
    // several paths for absoluteness, so the fixture has to match the host.
    #[cfg(target_os = "windows")]
    const FIXTURE_MTLS_CERT: &str = r"C:\ProgramData\Synthaea\certs\client.crt";
    #[cfg(target_os = "windows")]
    const FIXTURE_MTLS_KEY: &str = r"C:\ProgramData\Synthaea\certs\client.key";
    #[cfg(target_os = "windows")]
    const FIXTURE_LOG_DIR: &str = r"C:\ProgramData\Synthaea\logs";
    #[cfg(target_os = "windows")]
    const FIXTURE_STATE_DIR: &str = r"C:\ProgramData\Synthaea\state";
    #[cfg(target_os = "windows")]
    const FIXTURE_IPC_ENDPOINT: &str = r"\\.\pipe\synthaea-agent";

    #[cfg(not(target_os = "windows"))]
    const FIXTURE_MTLS_CERT: &str = "/etc/synthaea/certs/client.crt";
    #[cfg(not(target_os = "windows"))]
    const FIXTURE_MTLS_KEY: &str = "/etc/synthaea/certs/client.key";
    #[cfg(not(target_os = "windows"))]
    const FIXTURE_LOG_DIR: &str = "/var/log/synthaea";
    #[cfg(not(target_os = "windows"))]
    const FIXTURE_STATE_DIR: &str = "/var/lib/synthaea";
    #[cfg(not(target_os = "windows"))]
    const FIXTURE_IPC_ENDPOINT: &str = "/var/run/synthaea/agent.sock";

    fn valid_toml() -> String {
        // TOML strings interpret `\` as an escape character, so Windows
        // paths (`C:\…`, `\\.\pipe\…`) need every backslash doubled when
        // emitted into the file. Do that once here.
        let escape = |s: &str| s.replace('\\', "\\\\");
        format!(
            r#"schema_version = {v}

[server]
control_plane_url = "https://cp.example"
mtls_cert = "{cert}"
mtls_key = "{key}"
mtls_passphrase = "envvar:SYNTHAEA_MTLS_PASSPHRASE"

[log]
dir = "{log_dir}"
level = "info"
max_mb = 1024

[storage]
state_dir = "{state_dir}"
spool_max_mb = 4096

[ipc]
endpoint = "{ipc}"

[resources]
worker_threads = 0
max_reconnect_backoff_ms = 60000
"#,
            v = SCHEMA_VERSION,
            cert = escape(FIXTURE_MTLS_CERT),
            key = escape(FIXTURE_MTLS_KEY),
            log_dir = escape(FIXTURE_LOG_DIR),
            state_dir = escape(FIXTURE_STATE_DIR),
            ipc = escape(FIXTURE_IPC_ENDPOINT),
        )
    }

    fn write_tmp(contents: &str) -> tempfile::NamedTempFile {
        let mut f = tempfile::Builder::new()
            .suffix(".toml")
            .tempfile()
            .expect("tempfile");
        f.write_all(contents.as_bytes()).unwrap();
        f
    }

    #[test]
    fn loads_a_valid_file() {
        let f = write_tmp(&valid_toml());
        let cfg = load_from(f.path()).expect("valid config should load");
        assert_eq!(cfg.schema_version, SCHEMA_VERSION);
        assert_eq!(cfg.server.control_plane_url, "https://cp.example");
        assert_eq!(cfg.log.level, "info");
        assert_eq!(cfg.storage.spool_max_mb, 4096);
        assert_eq!(cfg.resources.worker_threads, 0);
        assert_eq!(cfg.resources.max_reconnect_backoff().as_secs(), 60);
    }

    #[test]
    fn an_absent_ca_cert_means_the_builtin_roots() {
        let f = write_tmp(&valid_toml());
        let cfg = load_from(f.path()).expect("valid config should load");
        assert_eq!(cfg.server.ca_cert, None);
    }

    #[test]
    fn a_configured_ca_cert_is_loaded() {
        let ca = FIXTURE_MTLS_CERT.replace("client.crt", "ca.pem");
        let toml = valid_toml().replace(
            "mtls_passphrase =",
            &format!(
                "ca_cert = \"{}\"\nmtls_passphrase =",
                ca.replace('\\', "\\\\")
            ),
        );
        let f = write_tmp(&toml);
        let cfg = load_from(f.path()).expect("valid config should load");
        assert_eq!(cfg.server.ca_cert.as_deref(), Some(Path::new(&ca)));
    }

    #[test]
    fn a_relative_ca_cert_is_rejected() {
        let toml = valid_toml().replace(
            "mtls_passphrase =",
            "ca_cert = \"certs/ca.pem\"\nmtls_passphrase =",
        );
        let f = write_tmp(&toml);
        match load_from(f.path()).unwrap_err() {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "server.ca_cert"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn an_absent_updates_section_means_no_ring_is_assigned() {
        let f = write_tmp(&valid_toml());
        let cfg = load_from(f.path()).expect("valid config should load");
        assert_eq!(cfg.updates.ring, None);
    }

    #[test]
    fn a_configured_ring_is_loaded() {
        let f = write_tmp(&format!(
            "{}\n[updates]\nring = \"canary_1\"\n",
            valid_toml()
        ));
        let cfg = load_from(f.path()).expect("valid config should load");
        assert_eq!(cfg.updates.ring.as_deref(), Some("canary_1"));
    }

    #[test]
    fn an_unknown_ring_is_refused_with_the_field_named() {
        let f = write_tmp(&format!("{}\n[updates]\nring = \"canary\"\n", valid_toml()));
        match load_from(f.path()).unwrap_err() {
            ConfigError::Invalid { field, value, .. } => {
                assert_eq!(field, "updates.ring");
                assert_eq!(value, "canary");
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn missing_file_at_explicit_path_is_io_not_notfound() {
        // Behaviour contract: an explicit --config or SYNTHAEA_CONFIG that
        // points at a missing file is Io (operator typo'd it), not
        // NotFound (which is reserved for the "install-time never
        // provisioned" case at the default path).
        let _guard = env_lock();
        // SAFETY: env access serialized by ENV_LOCK.
        unsafe {
            std::env::remove_var("SYNTHAEA_CONFIG");
        }
        let err = load(Some(Path::new("/tmp/definitely-not-there-xyz.toml"))).unwrap_err();
        assert!(matches!(err, ConfigError::Io { .. }));
    }

    #[test]
    fn schema_version_mismatch_is_a_specific_variant() {
        let bad = valid_toml().replace(
            &format!("schema_version = {}", SCHEMA_VERSION),
            &format!("schema_version = {}", SCHEMA_VERSION + 42),
        );
        let f = write_tmp(&bad);
        let err = load_from(f.path()).unwrap_err();
        match err {
            ConfigError::SchemaVersionMismatch {
                found, expected, ..
            } => {
                assert_eq!(found, SCHEMA_VERSION + 42);
                assert_eq!(expected, SCHEMA_VERSION);
            }
            other => panic!("expected SchemaVersionMismatch, got {other:?}"),
        }
    }

    #[test]
    fn missing_schema_version_is_a_parse_error() {
        // If the top-level `schema_version` field is absent, the probe
        // fails at the deserialize step (SchemaProbe.schema_version is a
        // required u32). The operator's fix is the same as any other
        // "missing required field": add it.
        let f = write_tmp(
            r#"[server]
control_plane_url = "https://cp.example"
"#,
        );
        let err = load_from(f.path()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    #[test]
    fn unknown_top_level_field_is_parse_error() {
        // deny_unknown_fields prevents a config file from silently
        // carrying a mistyped field name; catches `[serverr]` typos.
        let bad = valid_toml() + "\n[typo_section]\nfoo = 1\n";
        let f = write_tmp(&bad);
        let err = load_from(f.path()).unwrap_err();
        assert!(matches!(err, ConfigError::Parse { .. }));
    }

    #[test]
    fn non_https_url_fails_validation() {
        let bad = valid_toml().replace("https://cp.example", "http://cp.example");
        let f = write_tmp(&bad);
        let err = load_from(f.path()).unwrap_err();
        match err {
            ConfigError::Invalid { field, .. } => {
                assert_eq!(field, "server.control_plane_url");
            }
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn zero_log_max_mb_fails_validation() {
        let bad = valid_toml().replace("max_mb = 1024", "max_mb = 0");
        let f = write_tmp(&bad);
        let err = load_from(f.path()).unwrap_err();
        match err {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "log.max_mb"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    fn with_passphrase(literal: &str) -> String {
        valid_toml().replace(
            r#"mtls_passphrase = "envvar:SYNTHAEA_MTLS_PASSPHRASE""#,
            &format!("mtls_passphrase = {literal}"),
        )
    }

    #[test]
    fn cleartext_secret_is_rejected_as_secret_invalid() {
        // A bare cleartext value in a secret field must produce
        // `ConfigError::SecretInvalid`, NOT the generic `Parse` — this is the
        // whole point of the `SecretInvalid` variant, and the fix for
        // issue #281 (before the fix, this test asserted `Parse` and the
        // dedicated variant was dead code).
        let f = write_tmp(&with_passphrase(r#""hunter2""#));
        let err = load_from(f.path()).unwrap_err();
        match err {
            ConfigError::SecretInvalid { field, problem, .. } => {
                assert_eq!(field, "server.mtls_passphrase");
                assert_eq!(problem, crate::SecretRefError::UnsupportedProvider);
            }
            other => panic!("expected SecretInvalid, got {other:?}"),
        }
    }

    #[test]
    fn an_invalid_secret_error_does_not_contain_the_value() {
        let secret = "correct-horse-battery-staple";
        for literal in [
            format!(r#""{secret}""#),
            format!(r#""vault:{secret}""#),
            format!(r#"{{ value = "{secret}" }}"#),
        ] {
            let f = write_tmp(&with_passphrase(&literal));
            let err = load_from(f.path()).unwrap_err();
            assert!(
                matches!(err, ConfigError::SecretInvalid { .. }),
                "{literal}: expected SecretInvalid, got {err:?}"
            );
            assert!(!format!("{err}").contains(secret), "{literal}: {err}");
            assert!(!format!("{err:?}").contains(secret), "{literal}: {err:?}");
        }
    }

    #[test]
    fn a_non_string_secret_is_rejected_as_secret_invalid() {
        let f = write_tmp(&with_passphrase("12345"));
        let err = load_from(f.path()).unwrap_err();
        match err {
            ConfigError::SecretInvalid { problem, .. } => {
                assert_eq!(problem, crate::SecretRefError::NotAString);
            }
            other => panic!("expected SecretInvalid, got {other:?}"),
        }
    }

    #[test]
    fn every_secret_field_is_validated_before_typed_deserialization() {
        // Replace each string leaf of a valid config with a bare literal: if
        // typed deserialization rejects it as a secret, the field is a
        // `SecretRef` missing from `SECRET_FIELDS`, and its error would quote
        // the source line — the cleartext secret — instead of naming it.
        let document: toml::Table = toml::from_str(&valid_toml()).unwrap();
        for path in string_leaf_paths(&document, "") {
            let mut tampered = document.clone();
            set_leaf(&mut tampered, &path, toml::Value::String("hunter2".into()));
            let err = parse_and_validate(&toml::to_string(&tampered).unwrap(), Path::new("t"))
                .err()
                .map(|e| format!("{e}"))
                .unwrap_or_default();
            assert!(
                !err.contains(crate::secret::SECRET_REJECTED_PREFIX),
                "`{path}` is a SecretRef field missing from SECRET_FIELDS: {err}"
            );
        }
    }

    fn string_leaf_paths(table: &toml::Table, prefix: &str) -> Vec<String> {
        table
            .iter()
            .flat_map(|(key, value)| {
                let path = format!("{prefix}{key}");
                match value {
                    toml::Value::String(_) => vec![path],
                    toml::Value::Table(inner) => string_leaf_paths(inner, &format!("{path}.")),
                    _ => Vec::new(),
                }
            })
            .collect()
    }

    fn set_leaf(table: &mut toml::Table, dot_path: &str, leaf: toml::Value) {
        let (parents, key) = dot_path.rsplit_once('.').unwrap_or(("", dot_path));
        let mut current = table;
        for segment in parents.split('.').filter(|s| !s.is_empty()) {
            current = current[segment].as_table_mut().unwrap();
        }
        current.insert(key.to_string(), leaf);
    }

    #[test]
    fn env_override_applies_and_revalidates() {
        let _guard = env_lock();
        // SAFETY: env access serialized by ENV_LOCK.
        unsafe {
            std::env::set_var("SYNTHAEA_LOG_LEVEL", "debug");
            std::env::set_var("SYNTHAEA_SPOOL_MAX_MB", "8192");
        }
        let f = write_tmp(&valid_toml());
        let mut cfg = load_from(f.path()).unwrap();
        apply_env_overrides(&mut cfg, f.path()).unwrap();
        assert_eq!(cfg.log.level, "debug");
        assert_eq!(cfg.storage.spool_max_mb, 8192);
        // SAFETY: as above.
        unsafe {
            std::env::remove_var("SYNTHAEA_LOG_LEVEL");
            std::env::remove_var("SYNTHAEA_SPOOL_MAX_MB");
        }
    }

    #[test]
    fn env_override_bad_type_is_specific_variant() {
        let _guard = env_lock();
        // SAFETY: env access serialized by ENV_LOCK.
        unsafe {
            std::env::set_var("SYNTHAEA_SPOOL_MAX_MB", "not-a-number");
        }
        let f = write_tmp(&valid_toml());
        let mut cfg = load_from(f.path()).unwrap();
        let err = apply_env_overrides(&mut cfg, f.path()).unwrap_err();
        // SAFETY: as above.
        unsafe {
            std::env::remove_var("SYNTHAEA_SPOOL_MAX_MB");
        }
        match err {
            ConfigError::EnvOverrideParse { env_var, field, .. } => {
                assert_eq!(env_var, "SYNTHAEA_SPOOL_MAX_MB");
                assert_eq!(field, "storage.spool_max_mb");
            }
            other => panic!("expected EnvOverrideParse, got {other:?}"),
        }
    }

    #[test]
    fn env_override_bad_semantic_flags_the_field() {
        // The env value parses to the target type (a String) but violates
        // the log level enum. The overall failure surfaces via
        // validate_semantics, which produces `Invalid` with the field
        // path, not `EnvOverrideParse`.
        let _guard = env_lock();
        // SAFETY: env access serialized by ENV_LOCK.
        unsafe {
            std::env::set_var("SYNTHAEA_LOG_LEVEL", "verbose");
        }
        let f = write_tmp(&valid_toml());
        let mut cfg = load_from(f.path()).unwrap();
        let err = apply_env_overrides(&mut cfg, f.path()).unwrap_err();
        // SAFETY: as above.
        unsafe {
            std::env::remove_var("SYNTHAEA_LOG_LEVEL");
        }
        match err {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "log.level"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    /// An absolute path for the host OS, escaped for a TOML basic string.
    fn abs_log(name: &str) -> String {
        if cfg!(windows) {
            format!("C:\\\\logs\\\\{name}")
        } else {
            format!("/var/log/{name}")
        }
    }

    fn source(path: &str, kind: &str) -> String {
        format!("[[logs.sources]]\npath = \"{path}\"\nkind = \"{kind}\"\n\n")
    }

    fn load_with_logs(extra: &str) -> Result<AgentConfig, ConfigError> {
        let f = write_tmp(&format!("{}\n{extra}", valid_toml()));
        load_from(f.path())
    }

    #[test]
    fn no_logs_table_means_no_sources() {
        let cfg = load_with_logs("").unwrap();
        assert!(cfg.logs.sources.is_empty());
    }

    #[test]
    fn loads_declared_log_sources() {
        let extra = source(&abs_log("access.log"), "access_combined")
            + &source(&abs_log("mysql.err"), "mysql_error");
        let cfg = load_with_logs(&extra).unwrap();
        assert_eq!(cfg.logs.sources.len(), 2);
        assert_eq!(
            cfg.logs.sources[0].kind,
            crate::LogSourceKind::AccessCombined
        );
        assert_eq!(cfg.logs.sources[1].kind, crate::LogSourceKind::MysqlError);
    }

    #[test]
    fn a_relative_log_path_is_rejected() {
        match load_with_logs(&source("access.log", "access_common")).unwrap_err() {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "logs.sources[0].path"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn a_duplicate_log_path_is_rejected() {
        let p = abs_log("access.log");
        let extra = source(&p, "access_common") + &source(&p, "access_combined");
        match load_with_logs(&extra).unwrap_err() {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "logs.sources[1].path"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn an_unknown_kind_is_a_parse_error() {
        let err = load_with_logs(&source(&abs_log("a.log"), "postgres")).unwrap_err();
        assert!(!matches!(err, ConfigError::Invalid { .. }), "{err:?}");
    }

    #[test]
    fn too_many_log_sources_are_rejected() {
        let many: String = (0..=crate::MAX_LOG_SOURCES)
            .map(|i| source(&abs_log(&format!("{i}.log")), "access_common"))
            .collect();
        match load_with_logs(&many).unwrap_err() {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "logs.sources"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn no_detection_table_leaves_the_utc_offset_unset() {
        assert_eq!(
            load_with_logs("").unwrap().detection.utc_offset_minutes,
            None
        );
    }

    #[test]
    fn a_declared_utc_offset_is_loaded() {
        for (minutes, text) in [(120, "120"), (-300, "-300"), (840, "840"), (-720, "-720")] {
            let cfg =
                load_with_logs(&format!("[detection]\nutc_offset_minutes = {text}\n")).unwrap();
            assert_eq!(cfg.detection.utc_offset_minutes, Some(minutes));
        }
    }

    #[test]
    fn a_utc_offset_no_timezone_has_is_rejected() {
        for text in ["841", "-721", "7200"] {
            match load_with_logs(&format!("[detection]\nutc_offset_minutes = {text}\n"))
                .unwrap_err()
            {
                ConfigError::Invalid { field, .. } => {
                    assert_eq!(field, "detection.utc_offset_minutes");
                }
                other => panic!("expected Invalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn work_hours_and_exempt_accounts_default_to_nothing() {
        let cfg = load_with_logs("").unwrap();
        assert_eq!(cfg.detection.work_hours, None);
        assert!(cfg.detection.odd_hour_exempt_accounts.is_empty());
    }

    #[test]
    fn declared_work_hours_and_exempt_accounts_are_loaded() {
        let cfg = load_with_logs(
            "[detection]\nwork_hours = [22, 6]\nodd_hour_exempt_accounts = [\"svc_backup\", \"CORP\\\\oncall\"]\n",
        )
        .unwrap();
        assert_eq!(cfg.detection.work_hours, Some([22, 6]));
        assert_eq!(
            cfg.detection.odd_hour_exempt_accounts,
            ["svc_backup", "CORP\\oncall"]
        );
        assert!(load_with_logs("[detection]\nwork_hours = [0, 24]\n").is_ok());
    }

    #[test]
    fn work_hours_no_clock_has_are_rejected() {
        for text in ["[24, 6]", "[7, 25]", "[7, 0]", "[8, 8]", "[0, 0]"] {
            match load_with_logs(&format!("[detection]\nwork_hours = {text}\n")).unwrap_err() {
                ConfigError::Invalid { field, .. } => assert_eq!(field, "detection.work_hours"),
                other => panic!("expected Invalid for {text}, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_blank_or_too_long_exempt_list_is_rejected() {
        let many = vec!["\"a\""; 65].join(", ");
        for list in [
            "[\"\"]".to_string(),
            "[\"  \"]".to_string(),
            format!("[{many}]"),
        ] {
            match load_with_logs(&format!("[detection]\nodd_hour_exempt_accounts = {list}\n"))
                .unwrap_err()
            {
                ConfigError::Invalid { field, .. } => {
                    assert_eq!(field, "detection.odd_hour_exempt_accounts");
                }
                other => panic!("expected Invalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn exempt_entries_may_be_bound_to_a_sid_and_a_malformed_one_names_its_index() {
        let cfg = load_with_logs(
            "[detection]\nodd_hour_exempt_accounts = [\"svc_backup|S-1-5-21-1-2-3-1004\", \"oncall|S-1-5-21-1-2-3-*\", \"plain\"]\n",
        )
        .unwrap();
        assert_eq!(cfg.detection.odd_hour_exempt_accounts.len(), 3);
        for (list, index) in [
            ("[\"ok\", \"svc|not-a-sid\"]", 1),
            ("[\"svc|S-1-5--1\"]", 0),
            ("[\"a\", \"b\", \"|S-1-5-21-1\"]", 2),
            ("[\"a\", \"  \"]", 1),
        ] {
            match load_with_logs(&format!("[detection]\nodd_hour_exempt_accounts = {list}\n"))
                .unwrap_err()
            {
                ConfigError::Invalid { value, .. } => {
                    assert!(
                        value.starts_with(&format!("entry {index} ")),
                        "{list}: {value}"
                    );
                }
                other => panic!("expected Invalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn the_exempt_entry_grammar_matches_the_vectors_the_rules_use() {
        const VECTORS: &str = include_str!("../data/exempt-entry-vectors.txt");
        let mut checked = 0;
        for line in VECTORS
            .lines()
            .filter(|l| !l.is_empty() && !l.starts_with('#'))
        {
            let (kind, entry) = line.split_once('\t').expect(line);
            assert_eq!(
                exempt_entry_problem(entry).is_none(),
                kind == "ok",
                "{line:?}"
            );
            checked += 1;
        }
        assert!(checked >= 10, "the table was read: {checked}");
    }

    fn deception_table(dirs: &[String]) -> String {
        let list: Vec<String> = dirs.iter().map(|d| format!("\"{d}\"")).collect();
        format!("[deception]\ncanary_dirs = [{}]\n", list.join(", "))
    }

    #[test]
    fn no_deception_table_plants_nothing() {
        let cfg = load_with_logs("").unwrap();
        assert!(cfg.deception.canary_dirs.is_empty());
    }

    #[test]
    fn declared_canary_dirs_are_loaded() {
        let dirs = [abs_log("a"), abs_log("b")];
        let cfg = load_with_logs(&deception_table(&dirs)).unwrap();
        assert_eq!(cfg.deception.canary_dirs.len(), 2);
    }

    #[test]
    fn a_relative_canary_dir_is_rejected() {
        match load_with_logs(&deception_table(&["srv/share".into()])).unwrap_err() {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "deception.canary_dirs[0]"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn a_duplicate_canary_dir_is_rejected() {
        let d = abs_log("a");
        match load_with_logs(&deception_table(&[d.clone(), d])).unwrap_err() {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "deception.canary_dirs[1]"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn too_many_canary_dirs_are_rejected() {
        let many: Vec<String> = (0..=crate::MAX_CANARY_DIRS)
            .map(|i| abs_log(&i.to_string()))
            .collect();
        match load_with_logs(&deception_table(&many)).unwrap_err() {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "deception.canary_dirs"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn a_relative_allowed_executable_is_rejected() {
        let extra = "[deception]\nallow_exe = [\"updatedb\"]\n";
        match load_with_logs(extra).unwrap_err() {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "deception.allow_exe[0]"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn a_shell_or_interpreter_is_rejected_as_an_allowed_executable() {
        for exe in [
            "/usr/bin/bash",
            "/bin/sh",
            "/usr/bin/python3.12",
            "/usr/bin/perl",
            "/usr/bin/find",
            "/usr/bin/env",
        ] {
            let extra = format!("[deception]\nallow_exe = [\"{exe}\"]\n");
            match load_with_logs(&extra) {
                Err(ConfigError::Invalid { field, .. }) => {
                    assert_eq!(field, "deception.allow_exe[0]", "{exe}");
                }
                other => panic!("{exe}: expected Invalid, got {other:?}"),
            }
        }
    }

    #[test]
    fn an_indexer_is_accepted_as_an_allowed_executable() {
        if cfg!(windows) {
            return;
        }
        let extra =
            "[deception]\nallow_exe = [\"/usr/bin/updatedb.plocate\", \"/usr/sbin/bacula-fd\"]\n";
        let cfg = load_with_logs(extra).unwrap();
        assert_eq!(cfg.deception.allow_exe.len(), 2);
    }

    #[test]
    fn too_many_allowed_executables_are_rejected() {
        let many: Vec<String> = (0..=crate::MAX_CANARY_ALLOW_EXES)
            .map(|i| format!("\"{}\"", abs_log(&i.to_string())))
            .collect();
        let extra = format!("[deception]\nallow_exe = [{}]\n", many.join(", "));
        match load_with_logs(&extra).unwrap_err() {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "deception.allow_exe"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn no_response_table_means_no_policy_path() {
        let cfg = load_with_logs("").unwrap();
        assert_eq!(cfg.response.policy_path, None);
    }

    #[test]
    fn a_configured_policy_path_is_loaded() {
        let path = abs_log("response-policy.json");
        let cfg = load_with_logs(&format!(
            "[response]\npolicy_path = \"{}\"\n",
            path.replace('\\', "\\\\")
        ))
        .unwrap();
        assert_eq!(cfg.response.policy_path, Some(PathBuf::from(&path)));
    }

    #[test]
    fn a_relative_policy_path_is_rejected() {
        // Resolved by whichever binary reads the config; a relative value has no shared meaning,
        // so it fails at boot rather than silently naming a file under the wrong directory.
        match load_with_logs("[response]\npolicy_path = \"response-policy.json\"\n").unwrap_err() {
            ConfigError::Invalid { field, .. } => assert_eq!(field, "response.policy_path"),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    /// A parsed valid config for [`validate_semantics`] pins: mutate one field, check the
    /// exact rendered error.
    fn valid_config() -> AgentConfig {
        parse_and_validate(&valid_toml(), Path::new("pin.toml")).expect("valid config")
    }

    /// An absolute path on the host OS.
    fn abs_path(name: &str) -> PathBuf {
        if cfg!(windows) {
            PathBuf::from(format!(r"C:\pin\{name}"))
        } else {
            PathBuf::from(format!("/pin/{name}"))
        }
    }

    /// One change to a valid config that makes exactly one check fail.
    type Mutation = Box<dyn FnOnce(&mut AgentConfig)>;

    fn semantic_error(mutate: Mutation) -> String {
        let mut cfg = valid_config();
        mutate(&mut cfg);
        match validate_semantics(&cfg, Path::new("pin.toml")) {
            Err(err @ ConfigError::Invalid { .. }) => err.to_string(),
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    /// Pins the exact text of every [`ConfigError::Invalid`] that
    /// [`validate_semantics`] can return, so a restructuring of the checks cannot
    /// change what an operator reads.
    #[test]
    fn every_semantic_error_keeps_its_exact_message() {
        let msg = |field: &str, expected: &str, value: &str| {
            format!(
                "invalid value for `{field}` (expected {expected}, got `{value}`) in `pin.toml`."
            )
        };
        let abs_a = abs_path("a");
        let cases: Vec<(Mutation, String)> = vec![
            (
                Box::new(|c| c.server.control_plane_url = "http://cp".into()),
                msg("server.control_plane_url", "an `https://` URL", "http://cp"),
            ),
            (
                Box::new(|c| c.log.level = "Verbose".into()),
                msg(
                    "log.level",
                    "one of `trace`, `debug`, `info`, `warn`, `error`",
                    "Verbose",
                ),
            ),
            (
                Box::new(|c| c.log.max_mb = 0),
                msg(
                    "log.max_mb",
                    "a positive integer (0 is not accepted; state the cap explicitly)",
                    "0",
                ),
            ),
            (
                Box::new(|c| c.storage.spool_max_mb = 0),
                msg("storage.spool_max_mb", "a positive integer", "0"),
            ),
            (
                Box::new(|c| c.updates.ring = Some("beta".into())),
                msg(
                    "updates.ring",
                    "one of canary_0, canary_1, canary_2, prod",
                    "beta",
                ),
            ),
            (
                Box::new(|c| {
                    c.logs.sources = (0..=crate::MAX_LOG_SOURCES)
                        .map(|i| crate::LogSourceConfig {
                            path: abs_path(&i.to_string()),
                            kind: crate::LogSourceKind::AccessCommon,
                        })
                        .collect();
                }),
                msg("logs.sources", "at most 16 sources", "17 sources"),
            ),
            (
                Box::new(|c| {
                    c.logs.sources = vec![crate::LogSourceConfig {
                        path: "rel.log".into(),
                        kind: crate::LogSourceKind::AccessCommon,
                    }];
                }),
                msg(
                    "logs.sources[0].path",
                    "an absolute filesystem path",
                    "rel.log",
                ),
            ),
            (
                {
                    let p = abs_a.clone();
                    Box::new(move |c| {
                        let source = crate::LogSourceConfig {
                            path: p,
                            kind: crate::LogSourceKind::AccessCommon,
                        };
                        c.logs.sources = vec![source.clone(), source];
                    })
                },
                msg(
                    "logs.sources[1].path",
                    "a path declared once (two parsers on one file would read it twice)",
                    &abs_a.display().to_string(),
                ),
            ),
            (
                Box::new(|c| c.detection.utc_offset_minutes = Some(900)),
                msg(
                    "detection.utc_offset_minutes",
                    "minutes east of UTC, between -720 and 840",
                    "900",
                ),
            ),
            (
                Box::new(|c| c.detection.work_hours = Some([9, 9])),
                msg(
                    "detection.work_hours",
                    "[start, end]: start 0 to 23, end 1 to 24, start different from end",
                    "[9, 9]",
                ),
            ),
            (
                Box::new(|c| c.detection.odd_hour_exempt_accounts = vec!["ok".into(), " ".into()]),
                msg(
                    "detection.odd_hour_exempt_accounts",
                    "at most 64 entries, each `NAME` or `NAME|SID` (a SID `S-1-...` or a prefix ending in `-*`), none blank or over 256 bytes",
                    "entry 1 (\" \"): blank",
                ),
            ),
            (
                Box::new(|c| {
                    c.detection.odd_hour_exempt_accounts =
                        vec!["svc".into(); crate::MAX_ODD_HOUR_EXEMPT_ACCOUNTS + 1];
                }),
                msg(
                    "detection.odd_hour_exempt_accounts",
                    "at most 64 entries, each `NAME` or `NAME|SID` (a SID `S-1-...` or a prefix ending in `-*`), none blank or over 256 bytes",
                    "65 entries",
                ),
            ),
            (
                Box::new(|c| {
                    c.deception.canary_dirs = (0..=crate::MAX_CANARY_DIRS)
                        .map(|i| abs_path(&i.to_string()))
                        .collect();
                }),
                msg(
                    "deception.canary_dirs",
                    "at most 16 directories",
                    "17 directories",
                ),
            ),
            (
                Box::new(|c| c.deception.canary_dirs = vec!["srv/share".into()]),
                msg(
                    "deception.canary_dirs[0]",
                    "an absolute directory path",
                    "srv/share",
                ),
            ),
            (
                {
                    let p = abs_a.clone();
                    Box::new(move |c| c.deception.canary_dirs = vec![p.clone(), p])
                },
                msg(
                    "deception.canary_dirs[1]",
                    "a directory listed once",
                    &abs_a.display().to_string(),
                ),
            ),
            (
                Box::new(|c| {
                    c.deception.allow_exe = (0..=crate::MAX_CANARY_ALLOW_EXES)
                        .map(|i| abs_path(&i.to_string()))
                        .collect();
                }),
                msg(
                    "deception.allow_exe",
                    "at most 32 executables",
                    "33 executables",
                ),
            ),
            (
                Box::new(|c| c.deception.allow_exe = vec!["bash".into()]),
                msg(
                    "deception.allow_exe[0]",
                    "a specific indexer or backup binary, not a shell, interpreter or \
                     launcher (every script it runs would be allowed to read the canaries)",
                    "bash",
                ),
            ),
            (
                Box::new(|c| c.deception.allow_exe = vec!["updatedb".into()]),
                msg(
                    "deception.allow_exe[0]",
                    "an absolute executable path",
                    "updatedb",
                ),
            ),
            (
                Box::new(|c| c.ipc.endpoint = String::new()),
                msg(
                    "ipc.endpoint",
                    "a non-empty pipe name (Windows) or absolute socket path (Unix)",
                    "",
                ),
            ),
            (
                Box::new(|c| c.ipc.endpoint = "agent.sock".into()),
                if cfg!(windows) {
                    msg(
                        "ipc.endpoint",
                        r"a Windows named pipe (`\\.\pipe\...`)",
                        "agent.sock",
                    )
                } else {
                    msg(
                        "ipc.endpoint",
                        "an absolute filesystem path (Unix domain socket)",
                        "agent.sock",
                    )
                },
            ),
            (
                Box::new(|c| c.server.mtls_cert = "client.crt".into()),
                msg(
                    "server.mtls_cert",
                    "an absolute filesystem path",
                    "client.crt",
                ),
            ),
            (
                Box::new(|c| c.server.mtls_key = "client.key".into()),
                msg(
                    "server.mtls_key",
                    "an absolute filesystem path",
                    "client.key",
                ),
            ),
            (
                Box::new(|c| c.server.ca_cert = Some("ca.pem".into())),
                msg("server.ca_cert", "an absolute filesystem path", "ca.pem"),
            ),
            (
                Box::new(|c| c.storage.state_dir = "state".into()),
                msg("storage.state_dir", "an absolute filesystem path", "state"),
            ),
            (
                Box::new(|c| c.log.dir = "logs".into()),
                msg("log.dir", "an absolute filesystem path", "logs"),
            ),
        ];
        for (mutate, expected) in cases {
            assert_eq!(semantic_error(mutate), expected);
        }
    }

    /// When several fields are invalid, the one reported is fixed by the order of the
    /// checks: the URL and value checks first, the absolute-path checks of `server`,
    /// `storage` and `log` last.
    #[test]
    fn the_first_failing_check_in_order_is_the_one_reported() {
        let field_of = |mutate: fn(&mut AgentConfig)| {
            let mut cfg = valid_config();
            mutate(&mut cfg);
            match validate_semantics(&cfg, Path::new("pin.toml")) {
                Err(ConfigError::Invalid { field, .. }) => field,
                other => panic!("expected Invalid, got {other:?}"),
            }
        };
        assert_eq!(
            field_of(|c| {
                c.log.dir = "logs".into();
                c.server.control_plane_url = "http://cp".into();
            }),
            "server.control_plane_url"
        );
        assert_eq!(
            field_of(|c| {
                c.server.mtls_cert = "client.crt".into();
                c.log.level = "loud".into();
            }),
            "log.level"
        );
        assert_eq!(
            field_of(|c| {
                c.storage.state_dir = "state".into();
                c.ipc.endpoint = String::new();
            }),
            "ipc.endpoint"
        );
        assert_eq!(
            field_of(|c| {
                c.log.dir = "logs".into();
                c.storage.state_dir = "state".into();
                c.server.ca_cert = Some("ca.pem".into());
            }),
            "server.ca_cert"
        );
        assert_eq!(
            field_of(|c| {
                c.deception.canary_dirs = vec!["rel".into()];
                c.detection.work_hours = Some([30, 1]);
                c.logs.sources = vec![crate::LogSourceConfig {
                    path: "rel.log".into(),
                    kind: crate::LogSourceKind::AccessCommon,
                }];
            }),
            "logs.sources[0].path"
        );
    }
}
