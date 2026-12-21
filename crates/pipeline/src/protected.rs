//! Protected-resource monitoring (issue #71, capability 3): the agent watches its own
//! on-disk footprint through the live event stream, and treats a write-intent open, a
//! delete, or a rename (on either side — the resource moved away, or something else
//! moved onto its path) of one of those paths by any process other than itself as a
//! high-severity detection.
//!
//! Scope is deliberately limited to paths this agent process can know for certain at
//! its own runtime: its own executable (`std::env::current_exe`), its config file
//! (the path `config::discover` resolved at startup — the same file the configuration design makes
//! the agent fail fast over if it's missing, so it is worth protecting even though
//! operator-edited, not updater-managed), plus the alerts/events/heartbeat files it
//! was launched with. It does **not** cover the watchdog binary or the systemd
//! unit/OpenRC install surface — those live in `watchdog`'s own path resolution
//! (`apps/watchdog/src/service/linux.rs`), and naming them here would mean either guessing
//! the packaging layout or a cross-binary dependency, neither of which this pass takes
//! on; `watchdog::tamper` (#103) already covers that surface from the install/supervise
//! side.
//!
//! ## No `updater` allowlist (and why one line of #71 is stale)
//!
//! #71 originally called for treating `updater` as the one legitimate non-self writer
//! of these paths, since no updater existed yet to name. #30 shipped it since, and
//! turns out not to need the exception: `delivery::release::cmd_apply_release`
//! downloads and verifies a new release into its own `versions/<N>/` directory and only
//! then swaps the `current` symlink — it never writes into the version directory the
//! running process's `current_exe` already resolves to, and it does not touch the
//! config file, alerts, events, or heartbeat paths at all (those are runtime/operator
//! state, not release artifacts). So a real self-update never opens a path this module
//! watches for write, and there is nothing today for an allowlist to legitimately admit.

use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

use schema::{Event, sensor::EventSink};

use crate::sink::DetectionSink;

/// Builds the set of paths this process treats as its own protected resources.
/// Best-effort on the executable path: `current_exe` can fail (rare — e.g. the binary
/// was unlinked out from under a running process), in which case the binary just isn't
/// watched rather than failing agent startup over a self-protection nicety.
/// `config_path` is the path `config::discover` actually resolved at startup (not a
/// recomputed guess) — passing it rather than re-deriving it here keeps this module
/// agreeing with whichever of `--config`/`SYNTHAEA_CONFIG`/the OS default won.
///
/// Every path is made absolute here (via [`absolute_or_given`]) before it is
/// returned, whatever form the caller passed in. `matches_protected` below is a
/// path-*suffix* comparison against the absolute path a real `FileOpenEvent`
/// reports, so a still-relative protected path (`--config agent.toml`, `--alerts
/// alerts.ndjson` from a non-default working directory) would never match
/// anything and leave that resource silently unwatched — a real finding from
/// PR #770's review, caught on `config_path` specifically but just as true of
/// `alerts`/`events`, which is why the fix sits here rather than on one caller.
pub fn protected_paths(alerts: &Path, events: Option<&Path>, config_path: &Path) -> Vec<PathBuf> {
    let mut paths = vec![
        absolute_or_given(alerts),
        absolute_or_given(&tamper::progress::heartbeat_path_for(alerts)),
        absolute_or_given(config_path),
    ];
    paths.extend(events.map(absolute_or_given));
    if let Ok(exe) = std::env::current_exe() {
        // Already absolute by construction (the OS resolves it to a real path,
        // never the argv0 fragment a shell found via `$PATH`) — no second pass.
        paths.push(exe);
    }
    paths
}

/// `std::path::absolute(path)` resolved against the current directory, falling
/// back to `path` unchanged on the rare failure (an invalid path on this
/// platform, or `getcwd` itself failing) rather than dropping the path from
/// coverage entirely. Unlike `canonicalize`, this never touches the filesystem
/// and does not require the path to exist yet — true at startup for `alerts`/
/// `events`, which the agent itself creates.
fn absolute_or_given(path: &Path) -> PathBuf {
    std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf())
}

/// Wraps an inner [`EventSink`]: every event is forwarded unchanged, but a
/// [`Event::FileOpen`], [`Event::FileDelete`], [`Event::FileRename`] or [`Event::FileLink`]
/// touching one of `protected`'s paths from any pid other than this process's own fires a real
/// alert through `sink`, the same `alerts.ndjson` path a rule/correlator/Sigma
/// finding uses — a write-intent open, an outright delete, a rename on either
/// side (the resource moved away, or some other file swapped in at its path, an
/// exchange included), or a link at the path or to it (a second name the guard
/// would never see written through).
pub struct ProtectedResourceGuard<S> {
    inner: S,
    own_pid: u32,
    protected: Arc<[PathBuf]>,
    sink: Arc<DetectionSink>,
}

impl<S> ProtectedResourceGuard<S> {
    /// Wraps `inner`: an event that touches one of the `protected` paths from another
    /// process raises a tamper alert through `sink`.
    pub fn new(inner: S, protected: Vec<PathBuf>, sink: Arc<DetectionSink>) -> Self {
        Self {
            inner,
            own_pid: std::process::id(),
            protected: protected.into(),
            sink,
        }
    }
}

impl<S: EventSink> EventSink for ProtectedResourceGuard<S> {
    fn on_event(&self, event: Event) {
        if let Event::FileOpen(ref open) = event
            && open.meta.pid != self.own_pid
            && rules::has_write_intent(open.flags)
            && self
                .protected
                .iter()
                .any(|p| matches_protected(p, &open.path))
        {
            self.sink.emit(
                "T1562",
                &format!(
                    "pid {} (`{}`) opened protected agent resource {} for write",
                    open.meta.pid, open.meta.comm, open.path
                ),
            );
        } else if let Event::FileDelete(ref del) = event
            && del.meta.pid != self.own_pid
            && self
                .protected
                .iter()
                .any(|p| matches_protected(p, &del.path))
        {
            self.sink.emit(
                "T1562",
                &format!(
                    "pid {} (`{}`) deleted protected agent resource {}",
                    del.meta.pid, del.meta.comm, del.path
                ),
            );
        } else if let Event::FileRename(ref ren) = event
            && ren.meta.pid != self.own_pid
            && (self
                .protected
                .iter()
                .any(|p| matches_protected(p, &ren.old_path))
                || self
                    .protected
                    .iter()
                    .any(|p| matches_protected(p, &ren.new_path)))
        {
            let what = if ren.exchange { "exchanged" } else { "renamed" };
            self.sink.emit(
                "T1562",
                &format!(
                    "pid {} (`{}`) {what} protected agent resource {} -> {}",
                    ren.meta.pid, ren.meta.comm, ren.old_path, ren.new_path
                ),
            );
        } else if let Event::FileLink(ref link) = event
            && link.meta.pid != self.own_pid
            && self.protected.iter().any(|p| {
                matches_protected(p, &link.link_path)
                    || link
                        .resolved_target()
                        .is_some_and(|target| matches_protected(p, &target))
            })
        {
            // A second name for a protected file is a way past this guard: a write through it
            // reports the new name, which no protected path matches. A link made at a protected
            // path replaces the resource with whatever it points at.
            self.sink.emit(
                "T1562",
                &format!(
                    "pid {} (`{}`) made a {} on a protected agent resource: {} -> {}",
                    link.meta.pid,
                    link.meta.comm,
                    match link.kind {
                        schema::LinkKind::Symlink => "symlink",
                        schema::LinkKind::Hardlink => "hard link",
                    },
                    link.link_path,
                    link.target
                ),
            );
        }
        self.inner.on_event(event);
    }
}

/// `observed` may be relative to an unresolved directory file descriptor (the same
/// known eBPF-collector limitation `rules::check_persistence_write` tolerates) —
/// matching by path-component suffix, rather than full equality, handles a shortened
/// fragment while still comparing whole components (unlike a raw string suffix, which
/// would wrongly match `"myagent"` against a protected path ending in `"agent"`).
fn matches_protected(protected: &Path, observed: &str) -> bool {
    !observed.is_empty() && protected.ends_with(Path::new(observed))
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;
    use crate::sink::SinkStorage;

    struct CountingSink(Arc<AtomicUsize>);

    impl EventSink for CountingSink {
        fn on_event(&self, _event: Event) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }

    fn open_event(pid: u32, comm: &str, path: &str, flags: u32) -> Event {
        Event::FileOpen(schema::FileOpenEvent {
            meta: schema::EventMeta {
                pid,
                ppid: 1,
                comm: comm.to_string(),
                ..schema::fixtures::meta()
            },
            path: path.to_string(),
            flags,
        })
    }

    fn delete_event(pid: u32, comm: &str, path: &str) -> Event {
        Event::FileDelete(schema::FileDeleteEvent {
            meta: schema::EventMeta {
                pid,
                ppid: 1,
                comm: comm.to_string(),
                ..schema::fixtures::meta()
            },
            path: path.to_string(),
        })
    }

    fn rename_event(pid: u32, comm: &str, old_path: &str, new_path: &str) -> Event {
        Event::FileRename(schema::FileRenameEvent {
            meta: schema::EventMeta {
                pid,
                ppid: 1,
                comm: comm.to_string(),
                ..schema::fixtures::meta()
            },
            old_path: old_path.to_string(),
            new_path: new_path.to_string(),
            exchange: false,
            executable_path: None,
        })
    }

    const O_WRONLY: u32 = 0o1;
    const O_RDONLY: u32 = 0o0;

    fn config() -> &'static Path {
        Path::new("/etc/synthaea/agent.toml")
    }

    /// Resolves `p` the same way `protected_paths` now does internally, so a test
    /// comparing its output against a literal does not depend on this platform's
    /// absolute-path spelling (`/var/...` resolves differently on Windows than on
    /// Linux once `std::path::absolute` runs it through the current directory).
    /// A sink writing its alert and raw event logs into `alerts_dir`, the files the guard
    /// protects in these tests.
    fn sink_logging_in(alerts_dir: &Path) -> Arc<DetectionSink> {
        let storage = SinkStorage {
            events_path: Some(alerts_dir.join("events.jsonl")),
            ..SinkStorage::new(
                alerts_dir.join("alerts.ndjson"),
                alerts_dir.join("content"),
                alerts_dir.join("ml-registry"),
            )
        };
        Arc::new(DetectionSink::new(rules::RuleState::new(), storage).unwrap())
    }

    fn abs(p: &str) -> PathBuf {
        std::path::absolute(p).unwrap()
    }

    #[test]
    fn protected_paths_skip_the_events_file_when_there_is_none() {
        let alerts = std::path::Path::new("/var/log/synthaea/alerts.ndjson");
        let without = protected_paths(alerts, None, config());
        assert!(without.iter().all(|p| !p.ends_with("events.jsonl")));
        assert!(without.contains(&abs("/var/log/synthaea/alerts.ndjson")));
        let with = protected_paths(alerts, Some(std::path::Path::new("/tmp/e")), config());
        assert!(with.contains(&abs("/tmp/e")));
    }

    #[test]
    fn protected_paths_includes_the_resolved_config_path() {
        let alerts = std::path::Path::new("/var/log/synthaea/alerts.ndjson");
        let paths = protected_paths(alerts, None, config());
        assert!(
            paths.contains(&abs("/etc/synthaea/agent.toml")),
            "the config path `config::discover` resolved must be watched too"
        );
    }

    #[test]
    fn a_relative_config_path_is_still_watched() {
        // PR #770's review: `matches_protected` is a suffix comparison against an
        // *absolute* path a real `FileOpenEvent` reports, so a still-relative
        // `--config agent.toml` used to leave the config unwatched no matter what
        // actually opened it. `protected_paths` must resolve it before returning.
        let alerts = Path::new("/var/log/synthaea/alerts.ndjson");
        let relative = Path::new("agent.toml");
        let paths = protected_paths(alerts, None, relative);
        assert!(
            paths.iter().all(|p| p.is_absolute()),
            "every protected path must be absolute: {paths:?}"
        );
        let resolved = std::path::absolute(relative).unwrap();
        let observed = resolved.to_str().unwrap();
        assert!(
            paths.iter().any(|p| matches_protected(p, observed)),
            "a relative --config must still match the absolute path a real open reports: {paths:?}"
        );
    }

    #[test]
    fn matches_protected_needs_both_sides_resolved_the_same_way() {
        // Pins why `a_relative_config_path_is_still_watched` above matters: this
        // is not a bug in `matches_protected` itself (it is documented as a
        // suffix match), but a trap for any caller — `protected_paths`, not this
        // function — that does not make its protected paths absolute first.
        assert!(!matches_protected(
            Path::new("agent.toml"),
            "/home/u/agent.toml"
        ));
        assert!(matches_protected(
            Path::new("/etc/synthaea/agent.toml"),
            "/etc/synthaea/agent.toml"
        ));
    }

    #[test]
    fn matches_protected_tolerates_a_dfd_relative_suffix() {
        assert!(matches_protected(Path::new("/opt/synthaea/agent"), "agent"));
        assert!(!matches_protected(
            Path::new("/opt/synthaea/agent"),
            "myagent"
        ));
        assert!(!matches_protected(Path::new("/opt/synthaea/agent"), ""));
    }

    #[test]
    fn a_foreign_write_to_a_protected_path_fires_an_alert() {
        let forwarded = Arc::new(AtomicUsize::new(0));
        let alerts_dir =
            std::env::temp_dir().join(format!("protected-test-{}", std::process::id()));
        std::fs::create_dir_all(&alerts_dir).unwrap();
        let alerts = alerts_dir.join("alerts.ndjson");
        let events = alerts_dir.join("events.jsonl");
        let sink = sink_logging_in(&alerts_dir);

        let guard = ProtectedResourceGuard::new(
            CountingSink(forwarded.clone()),
            protected_paths(&alerts, Some(&events), config()),
            sink,
        );

        guard.on_event(open_event(9999, "evil", "alerts.ndjson", O_WRONLY));

        assert_eq!(
            forwarded.load(Ordering::Relaxed),
            1,
            "must still forward the event"
        );
        let written = std::fs::read_to_string(&alerts).unwrap();
        assert!(
            written.contains("T1562"),
            "expected a T1562 alert, got: {written}"
        );
        assert!(written.contains("evil"));

        let _ = std::fs::remove_dir_all(&alerts_dir);
    }

    #[test]
    fn a_foreign_write_to_the_config_file_fires_an_alert() {
        // The gap #71 explicitly flagged as uncovered: `agent.toml` is operator-edited,
        // not updater-managed, but a foreign process rewriting it (disabling rules,
        // pointing the agent at a rogue control plane) is exactly the kind of tamper
        // this module exists to catch — same as the binary or alerts path.
        let forwarded = Arc::new(AtomicUsize::new(0));
        let alerts_dir =
            std::env::temp_dir().join(format!("protected-test-config-{}", std::process::id()));
        std::fs::create_dir_all(&alerts_dir).unwrap();
        let alerts = alerts_dir.join("alerts.ndjson");
        let events = alerts_dir.join("events.jsonl");
        let sink = sink_logging_in(&alerts_dir);

        let guard = ProtectedResourceGuard::new(
            CountingSink(forwarded.clone()),
            protected_paths(&alerts, Some(&events), config()),
            sink,
        );

        guard.on_event(open_event(9999, "evil", "agent.toml", O_WRONLY));

        let written = std::fs::read_to_string(&alerts).unwrap();
        assert!(
            written.contains("T1562"),
            "expected a T1562 alert for the config write, got: {written}"
        );

        let _ = std::fs::remove_dir_all(&alerts_dir);
    }

    #[test]
    fn a_foreign_delete_of_a_protected_path_fires_an_alert() {
        // The other half of the gap `FileOpenEvent` alone left uncovered: `open(2)`
        // never sees an outright `unlink`/`rm`, only a write/truncate/overwrite.
        let forwarded = Arc::new(AtomicUsize::new(0));
        let alerts_dir =
            std::env::temp_dir().join(format!("protected-test-delete-{}", std::process::id()));
        std::fs::create_dir_all(&alerts_dir).unwrap();
        let alerts = alerts_dir.join("alerts.ndjson");
        let events = alerts_dir.join("events.jsonl");
        let sink = sink_logging_in(&alerts_dir);

        let guard = ProtectedResourceGuard::new(
            CountingSink(forwarded.clone()),
            protected_paths(&alerts, Some(&events), config()),
            sink,
        );

        guard.on_event(delete_event(9999, "evil", "alerts.ndjson"));

        assert_eq!(
            forwarded.load(Ordering::Relaxed),
            1,
            "must still forward the event"
        );
        let written = std::fs::read_to_string(&alerts).unwrap();
        assert!(
            written.contains("T1562"),
            "expected a T1562 alert for the delete, got: {written}"
        );

        let _ = std::fs::remove_dir_all(&alerts_dir);
    }

    #[test]
    fn a_foreign_rename_away_from_a_protected_path_fires_an_alert() {
        let forwarded = Arc::new(AtomicUsize::new(0));
        let alerts_dir =
            std::env::temp_dir().join(format!("protected-test-rename-away-{}", std::process::id()));
        std::fs::create_dir_all(&alerts_dir).unwrap();
        let alerts = alerts_dir.join("alerts.ndjson");
        let events = alerts_dir.join("events.jsonl");
        let sink = sink_logging_in(&alerts_dir);

        let guard = ProtectedResourceGuard::new(
            CountingSink(forwarded.clone()),
            protected_paths(&alerts, Some(&events), config()),
            sink,
        );

        guard.on_event(rename_event(9999, "evil", "agent.toml", "agent.toml.bak"));

        let written = std::fs::read_to_string(&alerts).unwrap();
        assert!(
            written.contains("T1562"),
            "expected a T1562 alert for the config moved away, got: {written}"
        );

        let _ = std::fs::remove_dir_all(&alerts_dir);
    }

    #[test]
    fn a_foreign_rename_onto_a_protected_path_fires_an_alert() {
        // The other side of a rename: something else swapped in at the protected
        // path's name, not the protected resource itself moving away.
        let forwarded = Arc::new(AtomicUsize::new(0));
        let alerts_dir =
            std::env::temp_dir().join(format!("protected-test-rename-onto-{}", std::process::id()));
        std::fs::create_dir_all(&alerts_dir).unwrap();
        let alerts = alerts_dir.join("alerts.ndjson");
        let events = alerts_dir.join("events.jsonl");
        let sink = sink_logging_in(&alerts_dir);

        let guard = ProtectedResourceGuard::new(
            CountingSink(forwarded.clone()),
            protected_paths(&alerts, Some(&events), config()),
            sink,
        );

        guard.on_event(rename_event(9999, "evil", "rogue.toml", "agent.toml"));

        let written = std::fs::read_to_string(&alerts).unwrap();
        assert!(
            written.contains("T1562"),
            "expected a T1562 alert for the swap onto the config path, got: {written}"
        );

        let _ = std::fs::remove_dir_all(&alerts_dir);
    }

    #[test]
    fn own_deletes_and_renames_never_alert() {
        let forwarded = Arc::new(AtomicUsize::new(0));
        let alerts_dir =
            std::env::temp_dir().join(format!("protected-test-self-dr-{}", std::process::id()));
        std::fs::create_dir_all(&alerts_dir).unwrap();
        let alerts = alerts_dir.join("alerts.ndjson");
        let events = alerts_dir.join("events.jsonl");
        let sink = sink_logging_in(&alerts_dir);

        let guard = ProtectedResourceGuard::new(
            CountingSink(forwarded.clone()),
            protected_paths(&alerts, Some(&events), config()),
            sink,
        );

        guard.on_event(delete_event(std::process::id(), "agent", "alerts.ndjson"));
        guard.on_event(rename_event(
            std::process::id(),
            "agent",
            "agent.toml",
            "agent.toml.bak",
        ));

        let written = std::fs::read_to_string(&alerts).unwrap();
        assert!(
            !written.contains("T1562"),
            "must not alert on its own deletes/renames, got: {written}"
        );

        let _ = std::fs::remove_dir_all(&alerts_dir);
    }

    fn link_event(pid: u32, kind: schema::LinkKind, target: &str, link_path: &str) -> Event {
        Event::FileLink(schema::FileLinkEvent {
            meta: schema::EventMeta {
                pid,
                ppid: 1,
                comm: "ln".to_string(),
                ..schema::fixtures::meta()
            },
            kind,
            target: target.to_string(),
            link_path: link_path.to_string(),
            ..schema::fixtures::file_link()
        })
    }

    /// Runs `events` through a guard over the default protected set and returns what reached
    /// `alerts.ndjson`, under a directory named after `name`.
    fn guard_alerts(name: &str, events: Vec<Event>) -> String {
        let alerts_dir =
            std::env::temp_dir().join(format!("protected-test-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&alerts_dir).unwrap();
        let alerts = alerts_dir.join("alerts.ndjson");
        let events_file = alerts_dir.join("events.jsonl");
        let guard = ProtectedResourceGuard::new(
            CountingSink(Arc::new(AtomicUsize::new(0))),
            protected_paths(&alerts, Some(&events_file), config()),
            sink_logging_in(&alerts_dir),
        );
        for event in events {
            guard.on_event(event);
        }
        let written = std::fs::read_to_string(&alerts).unwrap_or_default();
        let _ = std::fs::remove_dir_all(&alerts_dir);
        written
    }

    #[test]
    fn a_foreign_hard_link_or_symlink_to_a_protected_resource_fires_an_alert() {
        // A write through the new name reports the new name, which no protected path matches:
        // the link is the one event that names the protected file.
        for kind in [schema::LinkKind::Hardlink, schema::LinkKind::Symlink] {
            let written = guard_alerts(
                "link-to",
                vec![link_event(
                    9999,
                    kind,
                    "/etc/synthaea/agent.toml",
                    "/tmp/agent.toml",
                )],
            );
            assert!(written.contains("T1562"), "{kind:?}: {written}");
        }
    }

    #[test]
    fn a_foreign_link_made_at_a_protected_path_fires_an_alert() {
        let written = guard_alerts(
            "link-at",
            vec![link_event(
                9999,
                schema::LinkKind::Symlink,
                "/tmp/evil.toml",
                "/etc/synthaea/agent.toml",
            )],
        );
        assert!(written.contains("T1562"), "{written}");
    }

    #[test]
    fn a_link_between_unprotected_paths_and_the_agents_own_links_never_alert() {
        let written = guard_alerts(
            "link-quiet",
            vec![
                link_event(
                    9999,
                    schema::LinkKind::Symlink,
                    "/usr/bin/python3",
                    "/tmp/py",
                ),
                link_event(
                    std::process::id(),
                    schema::LinkKind::Symlink,
                    "/etc/synthaea/agent.toml",
                    "/tmp/agent.toml",
                ),
            ],
        );
        assert!(!written.contains("T1562"), "{written}");
    }

    #[test]
    fn a_foreign_rename_exchange_of_a_protected_resource_is_reported_as_an_exchange() {
        let exchange = Event::FileRename(schema::FileRenameEvent {
            exchange: true,
            ..match rename_event(9999, "evil", "/tmp/evil.toml", "/etc/synthaea/agent.toml") {
                Event::FileRename(rename) => rename,
                _ => unreachable!(),
            }
        });
        let written = guard_alerts("exchange", vec![exchange]);
        assert!(
            written.contains("exchanged protected agent resource"),
            "{written}"
        );
    }

    #[test]
    fn own_writes_never_alert() {
        let forwarded = Arc::new(AtomicUsize::new(0));
        let alerts_dir =
            std::env::temp_dir().join(format!("protected-test-self-{}", std::process::id()));
        std::fs::create_dir_all(&alerts_dir).unwrap();
        let alerts = alerts_dir.join("alerts.ndjson");
        let events = alerts_dir.join("events.jsonl");
        let sink = sink_logging_in(&alerts_dir);

        let guard = ProtectedResourceGuard::new(
            CountingSink(forwarded.clone()),
            protected_paths(&alerts, Some(&events), config()),
            sink,
        );

        guard.on_event(open_event(
            std::process::id(),
            "agent",
            "alerts.ndjson",
            O_WRONLY,
        ));

        let written = std::fs::read_to_string(&alerts).unwrap();
        assert!(
            !written.contains("T1562"),
            "must not alert on its own writes, got: {written}"
        );

        let _ = std::fs::remove_dir_all(&alerts_dir);
    }

    #[test]
    fn a_read_only_open_never_alerts() {
        let forwarded = Arc::new(AtomicUsize::new(0));
        let alerts_dir =
            std::env::temp_dir().join(format!("protected-test-read-{}", std::process::id()));
        std::fs::create_dir_all(&alerts_dir).unwrap();
        let alerts = alerts_dir.join("alerts.ndjson");
        let events = alerts_dir.join("events.jsonl");
        let sink = sink_logging_in(&alerts_dir);

        let guard = ProtectedResourceGuard::new(
            CountingSink(forwarded.clone()),
            protected_paths(&alerts, Some(&events), config()),
            sink,
        );

        guard.on_event(open_event(9999, "cat", "alerts.ndjson", O_RDONLY));

        let written = std::fs::read_to_string(&alerts).unwrap();
        assert!(
            !written.contains("T1562"),
            "a mere read must not alert, got: {written}"
        );

        let _ = std::fs::remove_dir_all(&alerts_dir);
    }
}
