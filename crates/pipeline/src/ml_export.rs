//! The behaviour vectors of the LLR calibration, for `agent ml-features behavior`.
//!
//! The Bayes filter scores [`correlator::BehaviorVector`]s, so its calibration must be fed by the
//! same code: this reads an `events.jsonl` capture and cuts each process's exec, connect and
//! file-open events into consecutive windows, one vector per non-empty window. A window opens at
//! a process's first event and closes at the first event more than `window` later, which opens
//! the next one (the cut the calibration has always used).
//!
//! The other extractors the training takes from the agent are in [`ml::export`].

use std::{
    collections::BTreeMap,
    io::{BufRead, Write},
    time::Duration,
};

use correlator::BehaviorVector;
use schema::Event;
use serde::Serialize;

/// One output line: a struct, so the f32 values print in their own shortest form, as every
/// `ml-features` op does (a `serde_json::Value` would print the f64 they widen to).
#[derive(Serialize)]
struct BehaviorRow {
    pid: u32,
    vectors: Vec<Vec<f32>>,
}

/// What a behaviour export read and wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BehaviorSummary {
    /// Lines that parsed as an event of any kind.
    pub events: usize,
    /// Of those, the exec, connect and file-open events the vector reads.
    pub used: usize,
    /// Lines that are not a `schema::Event`.
    pub skipped_lines: usize,
    /// Processes written.
    pub pids: usize,
}

/// Why a behaviour export stopped.
#[derive(Debug, thiserror::Error)]
pub enum BehaviorExportError {
    /// Reading the capture or writing the output failed.
    #[error("input/output error: {0}")]
    Io(#[from] std::io::Error),
    /// An output line could not be serialised.
    #[error("serialising a vector: {0}")]
    Serialize(#[from] serde_json::Error),
}

fn is_behavioral(event: &Event) -> bool {
    matches!(
        event,
        Event::Exec(_) | Event::Connect(_) | Event::FileOpen(_)
    )
}

/// Writes one `{pid, vectors}` line per process of the capture, in pid order. `vectors` holds one
/// 9-number vector per window, oldest first.
///
/// # Errors
/// I/O failures.
pub fn behavior_vectors(
    input: impl BufRead,
    mut out: impl Write,
    window: Duration,
) -> Result<BehaviorSummary, BehaviorExportError> {
    let mut summary = BehaviorSummary {
        events: 0,
        used: 0,
        skipped_lines: 0,
        pids: 0,
    };
    let mut by_pid: BTreeMap<u32, Vec<Event>> = BTreeMap::new();
    for line in ml::export::capture_lines(input) {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let Ok(event) = serde_json::from_str::<Event>(&line) else {
            summary.skipped_lines += 1;
            continue;
        };
        summary.events += 1;
        if is_behavioral(&event) {
            summary.used += 1;
            by_pid.entry(event.meta().pid).or_default().push(event);
        }
    }

    let window_ns = u64::try_from(window.as_nanos()).unwrap_or(u64::MAX);
    for (pid, mut events) in by_pid {
        // Stable: events with one timestamp keep their order in the capture.
        events.sort_by_key(|e| e.meta().timestamp_ns);
        let mut vectors: Vec<Vec<f32>> = Vec::new();
        let mut open: Vec<&Event> = Vec::new();
        let mut start = events[0].meta().timestamp_ns;
        for event in &events {
            let ts = event.meta().timestamp_ns;
            if ts - start > window_ns {
                vectors.extend(BehaviorVector::from_window(&open).map(|v| v.to_vec()));
                start = ts;
                open.clear();
            }
            open.push(event);
        }
        vectors.extend(BehaviorVector::from_window(&open).map(|v| v.to_vec()));
        serde_json::to_writer(&mut out, &BehaviorRow { pid, vectors })?;
        out.write_all(b"\n")?;
        summary.pids += 1;
    }
    Ok(summary)
}

#[cfg(test)]
mod tests {
    use schema::{ConnectEvent, ExecEvent, fixtures};

    use super::*;

    fn exec_at(pid: u32, ts: u64, image: &str) -> String {
        let mut e = ExecEvent {
            image_path: image.to_string(),
            ..fixtures::exec()
        };
        e.meta.pid = pid;
        e.meta.timestamp_ns = ts;
        serde_json::to_string(&Event::Exec(e)).unwrap()
    }

    fn connect_at(pid: u32, ts: u64) -> String {
        let mut c: ConnectEvent = fixtures::connect();
        c.meta.pid = pid;
        c.meta.timestamp_ns = ts;
        serde_json::to_string(&Event::Connect(c)).unwrap()
    }

    fn run(lines: &[String], window: Duration) -> (BehaviorSummary, Vec<serde_json::Value>) {
        let mut out = Vec::new();
        let summary = behavior_vectors(lines.join("\n").as_bytes(), &mut out, window).unwrap();
        let rows = String::from_utf8(out)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        (summary, rows)
    }

    const S: u64 = 1_000_000_000;

    #[test]
    fn a_process_inside_one_window_gets_one_vector() {
        let (summary, rows) = run(
            &[exec_at(7, S, "/bin/sh"), connect_at(7, 2 * S)],
            Duration::from_secs(60),
        );
        assert_eq!((summary.pids, summary.used), (1, 2));
        assert_eq!(rows[0]["pid"], 7);
        let vectors = rows[0]["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 1);
        assert_eq!(vectors[0].as_array().unwrap().len(), 9);
        assert_eq!(vectors[0][0], 1.0, "has_exec");
        assert_eq!(vectors[0][1], 1.0, "has_connect");
    }

    #[test]
    fn an_event_more_than_a_window_later_opens_the_next_one() {
        let (_, rows) = run(
            &[
                exec_at(7, S, "/bin/sh"),
                connect_at(7, 2 * S),
                connect_at(7, 10 * S),
            ],
            Duration::from_secs(5),
        );
        let vectors = rows[0]["vectors"].as_array().unwrap();
        assert_eq!(vectors.len(), 2, "the connect at 10 s starts a window");
        assert_eq!(vectors[1][0], 0.0, "the second window has no exec");
    }

    #[test]
    fn an_event_exactly_a_window_later_stays_in_the_window() {
        let (_, rows) = run(
            &[exec_at(7, S, "/bin/sh"), connect_at(7, 6 * S)],
            Duration::from_secs(5),
        );
        assert_eq!(rows[0]["vectors"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn a_suspicious_exec_path_is_flagged() {
        let (_, rows) = run(&[exec_at(7, S, "/tmp/payload")], Duration::from_secs(60));
        assert_eq!(rows[0]["vectors"][0][5], 1.0);
    }

    #[test]
    fn processes_come_out_in_pid_order_and_other_events_are_ignored() {
        let dns = r#"{"type":"dns_query","meta":{"pid":1,"ppid":0,"user":{"os":"unix","uid":0,"gid":0},"timestamp_ns":1,"comm":"x"},"query":"a.b","rcode":0}"#;
        let (summary, rows) = run(
            &[
                exec_at(9, S, "/bin/a"),
                exec_at(3, S, "/bin/b"),
                dns.to_string(),
            ],
            Duration::from_secs(60),
        );
        assert_eq!(
            summary.skipped_lines + summary.events - summary.used,
            1,
            "the dns line"
        );
        let pids: Vec<_> = rows.iter().map(|r| r["pid"].as_u64().unwrap()).collect();
        assert_eq!(pids, [3, 9]);
    }
}
