//! Feature vectors out of the Rust extractors, for the Python training (`agent ml-features`).
//!
//! The training pipeline used to keep its own copy of every extractor, held equal to this
//! crate's by golden files. It now asks this crate instead: one definition of each feature,
//! the one the agent scores with. Both entry points read and write JSON Lines so a Python
//! process can stream a whole dataset through one child process.
//!
//! - [`cmdline_vectors`]: one JSON string per input line (the command line, argv separated by
//!   NUL), one 9-number array per output line;
//! - [`correlation_vectors`]: an `events.jsonl` capture in, one `{pid, features, feature_names}`
//!   object per process out, each computed over the process's window at its last event (the
//!   semantics of the Python `aggregate_correlation`: `cutoff = last_ts - window`, keep
//!   `ts >= cutoff`).
//!
//! Values are written as `f32`, the precision the model is scored in at inference, so the
//! training set holds exactly the numbers the agent will compute.

use std::{
    collections::{BTreeMap, HashMap, HashSet},
    io::{BufRead, Write},
    time::Duration,
};

use event_window::EventBus;
use schema::Event;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};

use crate::features::{cmdline, correlation, lineage, rarity, t1};

/// Why an export stopped.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// Reading the input or writing the output failed.
    #[error("input/output error: {0}")]
    Io(#[from] std::io::Error),
    /// An input line of `cmdline` mode is not a JSON string.
    #[error("line {line}: not a JSON string: {source}")]
    BadCmdline {
        /// 1-based line number.
        line: usize,
        /// The parse failure.
        source: serde_json::Error,
    },
    /// A `rarity` line names a snapshot the snapshots file does not hold.
    #[error("line {line}: no snapshot {id}")]
    UnknownSnapshot {
        /// 1-based line number.
        line: usize,
        /// The snapshot id asked for.
        id: u64,
    },
    /// An output line could not be serialised (a feature was not finite).
    #[error("serialising a vector: {0}")]
    Serialize(#[from] serde_json::Error),
}

/// What a correlation export read and wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CorrelationSummary {
    /// Lines that parsed as an event of any kind.
    pub events: usize,
    /// Of those, the exec, connect, file-open and network-flow events the features count.
    pub modeled: usize,
    /// Lines that are not a `schema::Event` (blank lines are not counted).
    pub skipped_lines: usize,
    /// Vectors written, one per process.
    pub vectors: usize,
}

/// One output line of [`correlation_vectors`].
#[derive(Serialize)]
struct CorrelationRow<'a> {
    pid: u32,
    features: [f32; 8],
    feature_names: &'a [&'a str; 8],
}

/// Writes the 9 command-line features of every input line.
///
/// # Errors
/// [`ExportError::BadCmdline`] on a line that is not a JSON string, and I/O failures.
pub fn cmdline_vectors(input: impl BufRead, mut out: impl Write) -> Result<usize, ExportError> {
    let mut written = 0;
    for (index, line) in input.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let cmd: String =
            serde_json::from_str(&line).map_err(|source| ExportError::BadCmdline {
                line: index + 1,
                source,
            })?;
        serde_json::to_writer(&mut out, &cmdline::extract_features(&cmd))?;
        out.write_all(b"\n")?;
        // One answer per line, flushed: a caller that keeps this process open reads each one.
        out.flush()?;
        written += 1;
    }
    Ok(written)
}

/// Writes one correlation vector per process of an `events.jsonl` capture, in pid order.
///
/// Processes with fewer than `min_events` modeled events in their window are left out.
///
/// # Errors
/// I/O failures.
pub fn correlation_vectors(
    input: impl BufRead,
    mut out: impl Write,
    window: Duration,
    min_events: usize,
) -> Result<CorrelationSummary, ExportError> {
    let capture = read_capture(input)?;
    let mut summary = CorrelationSummary {
        events: capture.events,
        modeled: capture.modeled.len(),
        skipped_lines: capture.skipped_lines,
        vectors: 0,
    };
    let mut by_pid: BTreeMap<u32, Vec<Event>> = BTreeMap::new();
    for event in capture.modeled {
        by_pid.entry(event.meta().pid).or_default().push(event);
    }

    let window_ns = u64::try_from(window.as_nanos()).unwrap_or(u64::MAX);
    for (pid, mut events) in by_pid {
        // Stable: events with one timestamp keep their order in the log.
        events.sort_by_key(|e| e.meta().timestamp_ns);
        let Some(last_ts) = events.last().map(|e| e.meta().timestamp_ns) else {
            continue;
        };
        let cutoff = last_ts.saturating_sub(window_ns);
        let in_window: Vec<Event> = events
            .into_iter()
            .filter(|e| e.meta().timestamp_ns >= cutoff)
            .collect();
        if in_window.len() < min_events {
            continue;
        }
        let mut bus = EventBus::new(window);
        for event in in_window {
            bus.push(event);
        }
        let row = CorrelationRow {
            pid,
            features: correlation::extract_features(&bus, pid, None),
            feature_names: &correlation::FEATURE_NAMES,
        };
        serde_json::to_writer(&mut out, &row)?;
        out.write_all(b"\n")?;
        summary.vectors += 1;
    }
    Ok(summary)
}

/// What a read of a capture saw.
struct Capture {
    /// The exec, connect, file-open and network-flow events, in file order.
    modeled: Vec<Event>,
    events: usize,
    skipped_lines: usize,
}

fn read_capture(input: impl BufRead) -> Result<Capture, ExportError> {
    let mut capture = Capture {
        modeled: Vec::new(),
        events: 0,
        skipped_lines: 0,
    };
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(event) = serde_json::from_str::<Event>(&line) else {
            capture.skipped_lines += 1;
            continue;
        };
        capture.events += 1;
        if correlation::is_modeled(&event) {
            capture.modeled.push(event);
        }
    }
    Ok(capture)
}

/// How [`incarnation_records`] picks each process incarnation's window.
#[derive(Debug, Clone, Copy)]
pub struct IncarnationOptions {
    /// `Some(w)`: the correlation window of the training set. It ends at the incarnation's last
    /// event and holds every event of the *pid* (all of its incarnations) from `last - w` on, then
    /// reads the incarnation out of it. `None`: the incarnation's own events, all of them (the
    /// robustness evaluation, which scores a whole capture as one window).
    pub window: Option<Duration>,
    /// Skip an incarnation whose window holds fewer events than this.
    pub min_events: usize,
    /// Skip an incarnation that never exec'd: it has no command line to score.
    pub require_exec: bool,
}

/// `(pid, generation is unstamped, generation)`: the order the training set lists incarnations in.
type IncarnationKey = (u32, bool, u64);

/// What an incarnation export read and wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncarnationSummary {
    /// Lines that parsed as an event of any kind.
    pub events: usize,
    /// Of those, the events the features count.
    pub modeled: usize,
    /// Lines that are not a `schema::Event`.
    pub skipped_lines: usize,
    /// Records written.
    pub records: usize,
}

/// Writes one record per process incarnation `(pid, process_generation)` of a capture, ordered by
/// pid then generation (an unstamped one last).
///
/// A record holds the incarnation's identity, the exec's fields when it has one (the latest exec;
/// the first of equals), `correlation_features` (8) and, with an exec, `features`: the T1
/// vector, the command-line block then the correlation block.
///
/// # Errors
/// I/O failures.
pub fn incarnation_records(
    input: impl BufRead,
    mut out: impl Write,
    options: IncarnationOptions,
) -> Result<IncarnationSummary, ExportError> {
    let capture = read_capture(input)?;
    let events = &capture.modeled;
    let mut by_pid: HashMap<u32, Vec<usize>> = HashMap::new();
    let mut incarnations: BTreeMap<IncarnationKey, (Option<u64>, Vec<usize>)> = BTreeMap::new();
    for (i, event) in events.iter().enumerate() {
        let meta = event.meta();
        by_pid.entry(meta.pid).or_default().push(i);
        let generation = meta.process_generation;
        incarnations
            .entry((meta.pid, generation.is_none(), generation.unwrap_or(0)))
            .or_insert_with(|| (generation, Vec::new()))
            .1
            .push(i);
    }

    let mut records = 0;
    for ((pid, _, _), (generation, own)) in &incarnations {
        let exec = own
            .iter()
            .filter_map(|&i| match &events[i] {
                Event::Exec(e) => Some(e),
                _ => None,
            })
            .fold(None, |best: Option<&schema::ExecEvent>, e| match best {
                Some(b) if b.meta.timestamp_ns >= e.meta.timestamp_ns => Some(b),
                _ => Some(e),
            });
        if exec.is_none() && options.require_exec {
            continue;
        }
        let in_window: Vec<&Event> = match options.window {
            Some(window) => {
                let last_ts = own
                    .iter()
                    .map(|&i| events[i].meta().timestamp_ns)
                    .max()
                    .unwrap_or(0);
                let cutoff =
                    last_ts.saturating_sub(u64::try_from(window.as_nanos()).unwrap_or(u64::MAX));
                by_pid[pid]
                    .iter()
                    .map(|&i| &events[i])
                    .filter(|e| e.meta().timestamp_ns >= cutoff)
                    .collect()
            }
            None => own.iter().map(|&i| &events[i]).collect(),
        };
        // No eviction: the window was cut above, from the incarnation's own last event.
        let mut bus = EventBus::new(Duration::from_nanos(u64::MAX));
        for event in in_window {
            bus.push(event.clone());
        }
        let context = correlation::extract_features(&bus, *pid, *generation);
        if context[correlation::FEATURE_NAMES.len() - 1] < options.min_events as f32 {
            continue;
        }

        let mut record = Map::new();
        record.insert("pid".into(), json!(pid));
        if let Some(g) = generation {
            record.insert("process_generation".into(), json!(g));
        }
        if let Some(e) = exec {
            record.insert("image_path".into(), json!(e.image_path));
            record.insert("cmdline".into(), json!(e.cmdline));
            record.insert("argv".into(), json!(e.argv));
            if let Some(v) = &e.parent_comm {
                record.insert("parent_comm".into(), json!(v));
            }
            if let Some(v) = &e.parent_image_path {
                record.insert("parent_image_path".into(), json!(v));
            }
            let mut features: Vec<f32> = cmdline::extract_features(&e.ml_cmdline()).to_vec();
            features.extend_from_slice(&context);
            debug_assert_eq!(features.len(), t1::FEATURE_COUNT);
            record.insert("features".into(), json!(features));
        }
        record.insert("correlation_features".into(), json!(context));
        serde_json::to_writer(&mut out, &Value::Object(record))?;
        out.write_all(b"\n")?;
        records += 1;
    }
    Ok(IncarnationSummary {
        events: capture.events,
        modeled: capture.modeled.len(),
        skipped_lines: capture.skipped_lines,
        records,
    })
}

/// One input line of [`lineage_vectors`]: the two fields the features read, each possibly absent
/// or `null`.
#[derive(Deserialize)]
struct ParentFields {
    #[serde(default)]
    parent_comm: Option<String>,
    #[serde(default)]
    parent_image_path: Option<String>,
}

/// Writes the 6 lineage features of every input line (`{parent_comm?, parent_image_path?}`).
///
/// # Errors
/// [`ExportError::BadCmdline`] on a line that is not such an object (the variant is shared with
/// [`cmdline_vectors`]), and I/O failures.
pub fn lineage_vectors(input: impl BufRead, mut out: impl Write) -> Result<usize, ExportError> {
    let mut written = 0;
    for (index, line) in input.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let parent: ParentFields =
            serde_json::from_str(&line).map_err(|source| ExportError::BadCmdline {
                line: index + 1,
                source,
            })?;
        let vector = lineage::extract_from_parts(
            parent.parent_comm.as_deref(),
            parent.parent_image_path.as_deref(),
        );
        serde_json::to_writer(&mut out, &vector)?;
        out.write_all(b"\n")?;
        // One answer per line, flushed: a caller that keeps this process open reads each one.
        out.flush()?;
        written += 1;
    }
    Ok(written)
}

/// One snapshot of the common set, as the training builds it: the hashes seen on enough hosts and
/// how many hosts had reported.
#[derive(Deserialize)]
struct SnapshotLine {
    id: u64,
    hosts_covered: u64,
    common: Vec<String>,
}

struct ExactSet {
    common: HashSet<String>,
    hosts: u64,
}

impl rarity::CommonSet for ExactSet {
    fn contains(&self, sha256: &str) -> bool {
        self.common.contains(sha256)
    }

    fn hosts_covered(&self) -> u64 {
        self.hosts
    }
}

/// One input line of [`rarity_vectors`].
#[derive(Deserialize)]
struct RarityRequest {
    /// Anything: a value that is not a string has no usable hash.
    #[serde(default)]
    sha256: Value,
    /// The snapshot in force, by `id`; `null` when none was published yet.
    #[serde(default)]
    snapshot: Option<u64>,
    min_hosts: u64,
}

/// Writes the 2 rarity features of every input line (`{sha256, snapshot, min_hosts}`), against the
/// snapshots of `snapshots` (JSON Lines of `{id, hosts_covered, common}`).
///
/// # Errors
/// A snapshot or a line that does not parse, a line naming a snapshot the file lacks, and I/O
/// failures.
pub fn rarity_vectors(
    snapshots: impl BufRead,
    input: impl BufRead,
    mut out: impl Write,
) -> Result<usize, ExportError> {
    let mut sets: HashMap<u64, ExactSet> = HashMap::new();
    for line in snapshots.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let snap: SnapshotLine = serde_json::from_str(&line)?;
        sets.insert(
            snap.id,
            ExactSet {
                common: snap.common.into_iter().collect(),
                hosts: snap.hosts_covered,
            },
        );
    }
    let mut written = 0;
    for (index, line) in input.lines().enumerate() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let request: RarityRequest =
            serde_json::from_str(&line).map_err(|source| ExportError::BadCmdline {
                line: index + 1,
                source,
            })?;
        let set = match request.snapshot {
            Some(id) => Some(sets.get(&id).ok_or(ExportError::UnknownSnapshot {
                line: index + 1,
                id,
            })?),
            None => None,
        };
        let vector = rarity::extract_features(
            request.sha256.as_str(),
            set.map(|s| s as &dyn rarity::CommonSet),
            request.min_hosts,
        );
        serde_json::to_writer(&mut out, &vector)?;
        out.write_all(b"\n")?;
        // One answer per line, flushed: a caller that keeps this process open reads each one.
        out.flush()?;
        written += 1;
    }
    Ok(written)
}

/// The feature names of every extractor, and the lineage word lists, as one JSON object: what the
/// training needs to label columns without keeping a copy.
#[must_use]
pub fn names() -> Value {
    json!({
        "cmdline": cmdline::FEATURE_NAMES,
        "correlation": correlation::FEATURE_NAMES,
        "t1": t1::FEATURE_NAMES,
        "lineage": lineage::FEATURE_NAMES,
        "rarity": rarity::FEATURE_NAMES,
        "lineage_lists": {
            "shell_comms": lineage::SHELL_COMMS,
            "webserver_comms": lineage::WEBSERVER_COMMS,
            "office_comms": lineage::OFFICE_COMMS,
            "system_paths": lineage::SYSTEM_PATHS,
            "suspicious_paths": lineage::SUSPICIOUS_PATHS,
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cmdline_run(input: &str) -> Result<Vec<Vec<f32>>, ExportError> {
        let mut out = Vec::new();
        cmdline_vectors(input.as_bytes(), &mut out)?;
        Ok(String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect())
    }

    #[test]
    fn a_cmdline_line_gives_the_extractor_vector() {
        let rows = cmdline_run("\"ls\\u0000-la\\u0000\"\n\n\"\"\n").unwrap();
        assert_eq!(rows.len(), 2, "the blank line is skipped");
        assert_eq!(rows[0], cmdline::extract_features("ls\0-la\0").to_vec());
        assert_eq!(rows[1], vec![0.0; 9]);
    }

    #[test]
    fn a_line_that_is_not_a_json_string_names_its_number() {
        let err = cmdline_run("\"ok\"\nnot json\n").unwrap_err();
        assert!(
            matches!(err, ExportError::BadCmdline { line: 2, .. }),
            "{err}"
        );
    }

    #[test]
    fn an_empty_capture_writes_nothing() {
        let mut out = Vec::new();
        let s = correlation_vectors(&b""[..], &mut out, Duration::from_secs(60), 1).unwrap();
        assert!(out.is_empty());
        assert_eq!((s.events, s.modeled, s.vectors), (0, 0, 0));
    }

    #[test]
    fn lines_that_are_not_events_are_counted_and_skipped() {
        let mut out = Vec::new();
        let s = correlation_vectors(
            &b"{\"hello\":1}\nnot json\n"[..],
            &mut out,
            Duration::from_secs(60),
            1,
        )
        .unwrap();
        assert_eq!(s.skipped_lines, 2);
        assert_eq!(s.vectors, 0);
    }
}
