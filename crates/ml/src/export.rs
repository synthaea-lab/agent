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
    collections::BTreeMap,
    io::{BufRead, Write},
    time::Duration,
};

use event_window::EventBus;
use schema::Event;
use serde::Serialize;

use crate::features::{cmdline, correlation};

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
    let mut summary = CorrelationSummary {
        events: 0,
        modeled: 0,
        skipped_lines: 0,
        vectors: 0,
    };
    let mut by_pid: BTreeMap<u32, Vec<Event>> = BTreeMap::new();
    for line in input.lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(event) = serde_json::from_str::<Event>(&line) else {
            summary.skipped_lines += 1;
            continue;
        };
        summary.events += 1;
        if !correlation::is_modeled(&event) {
            continue;
        }
        summary.modeled += 1;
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
