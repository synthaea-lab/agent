//! Pure `/proc` text parsing: cmdline blobs and `stat` lines. No eBPF, no
//! caching, no I/O beyond the reads themselves — the drain loop (`sensor`) and
//! the lineage seeding (`ebpf`) call in here. Split out of `sensor.rs` when
//! that file had accumulated five concerns.

/// Splits a NUL-separated `/proc/<pid>/cmdline` blob into argv tokens. The kernel
/// gives exactly the `execve` argument vector, each element NUL-terminated; a trailing
/// empty element from the final NUL is dropped, and any interior empty argument is
/// kept (a process is free to pass `""`). Non-UTF-8 bytes are replaced, never fatal.
pub(crate) fn parse_proc_cmdline(blob: &[u8]) -> Vec<String> {
    let trimmed = blob.strip_suffix(b"\0").unwrap_or(blob);
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(|&b| b == 0)
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

/// argv of `pid`, read from `/proc/<pid>/cmdline` when the `exec` event is drained.
///
/// Deliberately not read in the probe: that needed a `mm_struct` frozen offset, the
/// last non-portable read (issue #152). Two consequences, both accepted because
/// `cmdline`/`argv` are display/analysis inputs and never an identity — that is
/// `image_path`, still read authoritatively in the probe at `sched_process_exec`:
///
/// - **Race.** A process that exits in the few milliseconds before userspace drains
///   the ring buffer leaves no `/proc` entry (empty argv); if its pid is already
///   reused in that window the argv is the successor's.
/// - **Not exec-time.** `/proc/<pid>/cmdline` reflects `mm->arg_*` *now*, not at
///   `execve`. A process can rewrite its own argv region (write through
///   `arg_start..arg_end`, or move the pointers with `prctl(PR_SET_MM_ARG_*)`) between
///   exec and the drain, so a cmdline-substring rule (base64 decode, `curl | sh`) can
///   be evaded or spoofed by a process willing to scribble its own stack. The old
///   probe-side read captured argv atomically at exec and did not have this gap.
///   Tightening it — a `/proc` read triggered from the probe via task-work, or an
///   `arg_start` snapshot once aya has CO-RE — is a separate follow-up, not this
///   change.
///
/// Not usable on `WSL2`: kernel 6.6 returns `ENOENT` here for every pid, including
/// a live `sleep 60` with a confirmed parent — the `WSL` interop layer between the
/// eBPF context and the agent's `/proc` view, not the drain race. `WSL2` is not a
/// supported platform; recorded so it is not re-investigated (Nikolas, 2026-09-10).
///
/// Reads at most one byte past [`schema::ARGV_CAPTURE_BUDGET`] (#1112): enough for
/// `normalize::exec`'s cut to see the argv is over and flag it, without copying a
/// padded exec's ~2 MiB on every drain.
pub(crate) fn read_proc_cmdline(pid: u32) -> Vec<String> {
    match read_cmdline_file(&format!("/proc/{pid}/cmdline")) {
        Ok(argv) => argv,
        // The expected exit race (process already gone) is silent; anything else
        // (EACCES, EIO) is worth a line when tracing a capture gap on some kernel.
        Err(e) if is_proc_exit_race(&e) => Vec::new(),
        Err(e) => {
            tracing::debug!(pid, error = %e, "read /proc/<pid>/cmdline failed");
            Vec::new()
        }
    }
}

/// The argv in a `cmdline`-shaped file, read up to one byte past
/// [`schema::ARGV_CAPTURE_BUDGET`] so the cut in `normalize::exec` can tell an
/// argv that is over the budget from one that fits exactly.
fn read_cmdline_file(path: &str) -> std::io::Result<Vec<String>> {
    read_capped(path, schema::ARGV_CAPTURE_BUDGET + 1).map(|blob| parse_proc_cmdline(&blob))
}

/// The first `limit` bytes of the file at `path`.
fn read_capped(path: &str, limit: usize) -> std::io::Result<Vec<u8>> {
    use std::io::Read as _;
    let mut blob = Vec::new();
    std::fs::File::open(path)?
        .take(u64::try_from(limit).unwrap_or(u64::MAX))
        .read_to_end(&mut blob)?;
    Ok(blob)
}

/// The argv of an exec event and how many bytes of its argument block were not captured
/// (<https://github.com/synthaea-lab/agent/issues/48>, the argv-window design's truth table).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExecArgvCapture {
    pub(crate) argv: Vec<String>,
    /// `Some(0)`: the whole block. `Some(n)`: `n` bytes between the windows were not read.
    /// `None`: unknown, the sensor saw nothing to measure against.
    pub(crate) omitted_bytes: Option<u32>,
}

/// argv of an exec event (<https://github.com/synthaea-lab/agent/issues/48>): the probe's exec-time windows when it read them, else
/// [`read_proc_cmdline`] now (the fallback rows of the argv-window design's table). A block over
/// the window
/// is never completed from `/proc`: that read is not exec-time, and a process can rewrite its
/// argument region before it (Consequences).
pub(crate) fn exec_argv(
    event: &sensor_linux_wire::ExecEvent,
    windows: &sensor_linux_wire::ExecArgv<'_>,
) -> ExecArgvCapture {
    if windows.head.is_empty() {
        let argv = read_proc_cmdline(event.meta.pid);
        // A live process gave its whole argv (a cut past the 32 KiB budget is turned into
        // `None` by `normalize::exec`); an empty read is a process already gone: unknown.
        let omitted_bytes = (!argv.is_empty()).then_some(0);
        return ExecArgvCapture {
            argv,
            omitted_bytes,
        };
    }
    argv_from_windows(windows)
}

/// The pure half of [`exec_argv`], for windows the probe read (a non-empty head).
///
/// Tokens are split on NUL. A token cut by a window edge is kept with the bytes that were
/// read: the last token of the head, and the first token of the tail (the tail is not known to
/// start on a token boundary). The two windows stay separate tokens, never fused, and no marker
/// is added: the loss is carried by `omitted_bytes`, which a process cannot forge by writing a
/// marker into its own arguments.
fn argv_from_windows(windows: &sensor_linux_wire::ExecArgv<'_>) -> ExecArgvCapture {
    let mut argv = parse_proc_cmdline(windows.head);
    let captured = windows.head.len() + windows.tail.len();
    if !windows.tail.is_empty() {
        let mut tail = parse_proc_cmdline(windows.tail);
        // A tail that starts exactly on a separator begins with an empty piece: the end of a
        // token the head already holds, not an empty argument of its own.
        if windows.tail.first() == Some(&0) && tail.first().is_some_and(String::is_empty) {
            tail.remove(0);
        }
        argv.extend(tail);
    }
    let total = windows.total as usize;
    let omitted_bytes = u32::try_from(total.saturating_sub(captured)).unwrap_or(u32::MAX);
    ExecArgvCapture {
        argv,
        omitted_bytes: Some(omitted_bytes),
    }
}

/// Environment variable names the sensor captures at exec time (`ExecEvent::env_security`,
/// issue #363): the dynamic-linker-hijack family, defined once in the wire crate because the
/// exec probe keys its captured values on the same table. Deliberately an allowlist capture,
/// never the whole environment — environments carry secrets and multi-KB noise; only names on
/// this list are ever kept, and only when present.
const SECURITY_ENV_NAMES: [&str; sensor_linux_wire::ENV_SLOT_COUNT] =
    sensor_linux_wire::ENV_SECURITY_NAMES;

/// Splits a NUL-separated `/proc/<pid>/environ` blob into `(name, value)` pairs, keeping
/// only names in [`SECURITY_ENV_NAMES`] — same present-only, allowlist-only discipline as
/// that constant's doc. An entry without a `=` is skipped (should not happen for a real
/// environment, but procfs makes no format guarantee worth trusting blindly).
pub(crate) fn parse_proc_environ_security(blob: &[u8]) -> Vec<(String, String)> {
    let trimmed = blob.strip_suffix(b"\0").unwrap_or(blob);
    if trimmed.is_empty() {
        return Vec::new();
    }
    trimmed
        .split(|&b| b == 0)
        .filter_map(|entry| {
            let text = String::from_utf8_lossy(entry);
            let (name, value) = text.split_once('=')?;
            SECURITY_ENV_NAMES
                .contains(&name)
                .then(|| (name.to_string(), value.to_string()))
        })
        .collect()
}

/// Security-relevant environment of `pid`, read from `/proc/<pid>/environ` when the
/// `exec` event is drained. Same timing/race/non-portability tradeoffs as
/// [`read_proc_cmdline`] (same file family, same drain-time read) — see that function's
/// doc: a process that has already exited yields an empty result, not an error.
pub(crate) fn read_proc_environ_security(pid: u32) -> Vec<(String, String)> {
    match std::fs::read(format!("/proc/{pid}/environ")) {
        Ok(blob) => parse_proc_environ_security(&blob),
        Err(e) if is_proc_exit_race(&e) => Vec::new(),
        Err(e) => {
            tracing::debug!(pid, error = %e, "read /proc/<pid>/environ failed");
            Vec::new()
        }
    }
}

/// The security-relevant environment of an exec event (#465, #363): the values the probe kept
/// while it scanned the environment at exec time, else `/proc/<pid>/environ`, the drain-time read
/// that a short-lived process had already outlived.
///
/// A scan that reached the end of the block is the whole answer, and `/proc` is not read. A scan
/// that stopped early (`incomplete`) is completed from `/proc`, which can still be late; an exec
/// the probe did not scan at all (no BTF offsets) is `/proc` alone, as before.
///
/// What the probe could not keep whole is reported, not hidden: a value longer than its slot ends
/// with [`schema::ENV_VALUE_CUT`], and a name the block sets more than once gets an extra
/// `(name, schema::ENV_VALUE_REPEATED)` pair, because the loaders disagree on which occurrence
/// counts (glibc the last, musl the first) and the probe keeps only the last. A rule that sees
/// either must not call the exec clean.
pub(crate) fn exec_env_security(
    pid: u32,
    env: &sensor_linux_wire::ExecEnv<'_>,
) -> Vec<(String, String)> {
    if !env.scanned() {
        return read_proc_environ_security(pid);
    }
    let mut out: Vec<(String, String)> = env
        .values()
        .map(|(name, value, cut)| {
            let mut value = String::from_utf8_lossy(value).into_owned();
            if cut {
                value.push_str(schema::ENV_VALUE_CUT);
            }
            (name.to_string(), value)
        })
        .collect();
    out.extend(
        env.repeated_names()
            .map(|name| (name.to_string(), schema::ENV_VALUE_REPEATED.to_string())),
    );
    if env.incomplete() {
        for entry in read_proc_environ_security(pid) {
            // `/proc` lists every occurrence, so an entry the probe already has, name and value,
            // is skipped and a different value of the same name is kept next to it.
            if !out.contains(&entry) {
                out.push(entry);
            }
        }
    }
    out
}

/// The executed image of `pid` with its symlinks resolved, for [`ExecEvent::image_realpath`]
/// (#453), read from `/proc/<pid>/exe` when the exec event is drained.
///
/// The exec reports `bprm->filename`, the path the caller named: a virtualenv's
/// `venv/bin/python` is reported under `$HOME`, though it is a symlink to the system
/// interpreter. The kernel resolves the link when it loads the image and exposes the result
/// at `/proc/<pid>/exe`, which the process cannot forge. Same drain-time read, and same
/// exit race (a process already gone gives `None`), as [`read_proc_cmdline`].
///
/// The link is kept only when [`confirmed_realpath`] agrees with it, and only for a process
/// in the agent's own mount namespace, whose paths the agent can resolve itself. `None`
/// means "no resolved image to add": the exec path is not a symlink, the process is gone, in
/// another mount namespace, or its image changed since the exec.
pub(crate) fn read_exec_realpath(pid: u32, image_path: &str) -> Option<String> {
    let exe = match std::fs::read_link(format!("/proc/{pid}/exe")) {
        Ok(target) => target,
        Err(e) if is_proc_exit_race(&e) => return None,
        Err(e) => {
            tracing::debug!(pid, error = %e, "readlink /proc/<pid>/exe failed");
            return None;
        }
    };
    // The common case, an exec path that is not a symlink: nothing to add, and no further
    // syscall spent on it.
    if exe.as_os_str() == image_path {
        return None;
    }
    if !shares_mount_namespace(pid) {
        return None;
    }
    confirmed_realpath(image_path, &exe, |path| std::fs::canonicalize(path).ok())
}

/// Whether `pid` is in the agent's own mount namespace: a path in another one (a container's
/// root) names a different file on the host, so the agent cannot check it against its own view.
fn shares_mount_namespace(pid: u32) -> bool {
    let theirs = std::fs::read_link(format!("/proc/{pid}/ns/mnt"));
    let ours = std::fs::read_link("/proc/self/ns/mnt");
    matches!((theirs, ours), (Ok(theirs), Ok(ours)) if theirs == ours)
}

/// The pure half of [`read_exec_realpath`]: `exe` (what `/proc/<pid>/exe` named) when it is
/// the same file the exec path resolves to, else `None`.
///
/// Agreement is what makes the read sound against the drain-time race. `exe` alone could name
/// an image the process re-exec'd into after the exec this event describes, and the exec path
/// alone, resolved now, could be a symlink an attacker re-pointed after it ran something else.
/// Both name the same file only when neither happened. An exec path that is relative cannot be
/// resolved from the agent's directory, a link to a file that was deleted (`… (deleted)`) is no
/// longer a path, and a name that is not UTF-8 cannot be carried: each gives `None`.
fn confirmed_realpath(
    image_path: &str,
    exe: &std::path::Path,
    canonicalize: impl Fn(&std::path::Path) -> Option<std::path::PathBuf>,
) -> Option<String> {
    let image = std::path::Path::new(image_path);
    if !image.is_absolute() {
        return None;
    }
    let exe_str = exe.to_str()?;
    if exe_str.is_empty() || exe_str.ends_with(" (deleted)") || exe_str == image_path {
        return None;
    }
    (canonicalize(image)?.as_path() == exe).then(|| exe_str.to_owned())
}

/// Whether an error from reading `/proc/<pid>/*` is the process having already exited
/// (the accepted race) rather than a real capture gap. `open()` on a dead pid gives
/// `ENOENT`; a `read()` that loses the task mid-flight can surface `ESRCH`, which
/// `std::io` maps to `Uncategorized`, not `NotFound` — so the raw errno is checked too.
fn is_proc_exit_race(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::NotFound || e.raw_os_error() == Some(libc::ESRCH)
}

/// Splits a `/proc/<pid>/stat` line into `(ppid, comm)`. `comm` is parenthesised and
/// may itself contain spaces and `)` (e.g. `(a )b)`), so the fields after it are read
/// from the last `)`, not by whitespace-splitting the whole line.
pub(crate) fn parse_stat_ppid_comm(stat: &str) -> Option<(u32, &str)> {
    let open = stat.find('(')?;
    let close = stat.rfind(')')?;
    let comm = stat.get(open + 1..close)?;
    // After ") " comes: state (1 field), then ppid.
    let rest = stat.get(close + 1..)?;
    let mut fields = rest.split_whitespace();
    let _state = fields.next()?;
    let ppid: u32 = fields.next()?.parse().ok()?;
    Some((ppid, comm))
}

/// The generation stamp of a process that predates the agent: its `starttime`, tagged so
/// it can never equal a live `bpf_ktime_get_ns()` stamp (issue #519). `0` ("no stamp")
/// when `starttime` is unreadable: better unknown than wrong. One definition for the
/// `PROC_LINEAGE` priming and the parent-image priming, which must agree.
pub(crate) fn primed_generation(stat: &str) -> u64 {
    parse_stat_starttime(stat).map_or(0, |ticks| ticks | sensor_linux_wire::PRIMED_GENERATION_BIT)
}

/// A process running when the agent starts, as the parent-image cache is primed with it (#768).
pub(crate) struct PrimedImage {
    pub(crate) pid: u32,
    /// [`primed_generation`] of its `stat`.
    pub(crate) generation: u64,
    /// `/proc/<pid>/exe`.
    pub(crate) image: String,
    /// `/proc/<pid>/cmdline` joined with spaces as `normalize::exec` renders an exec's, read
    /// only as far as the cache keeps it; empty when unreadable.
    pub(crate) cmdline: String,
}

/// Every running process's pid, primed generation, executable path and command line, read
/// from `/proc`, for seeding the parent-image cache (#768). Best effort: a process that
/// vanishes mid-scan, a kernel thread (no `exe`) or an unreadable link is skipped, and
/// so is one whose stamp is unknown. Stops after `limit` entries.
pub(crate) fn read_proc_images(limit: usize) -> Vec<PrimedImage> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut images = Vec::new();
    for entry in entries.flatten() {
        if images.len() >= limit {
            break;
        }
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(exe) = std::fs::read_link(entry.path().join("exe")) else {
            continue;
        };
        let Ok(stat) = std::fs::read_to_string(entry.path().join("stat")) else {
            continue;
        };
        let generation = primed_generation(&stat);
        if generation != 0 {
            let cmdline = read_capped(
                &format!("/proc/{pid}/cmdline"),
                crate::parent_image::PARENT_CMDLINE_CACHE_BYTES,
            )
            .map(|blob| parse_proc_cmdline(&blob).join(" "))
            .unwrap_or_default();
            images.push(PrimedImage {
                pid,
                generation,
                image: exe.to_string_lossy().into_owned(),
                cmdline,
            });
        }
    }
    images
}

/// A process running when the agent starts, as `RuleState::seed_processes` takes it (#17).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SeedProcess {
    /// The process id.
    pub pid: u32,
    /// `/proc/<pid>/comm`.
    pub comm: String,
    /// `/proc/<pid>/exe`, `None` when the link is unreadable (another user's process without
    /// root), absent (a kernel thread) or ends in " (deleted)" (the path is no longer a file).
    pub image: Option<String>,
    /// The incarnation stamp the sensor puts on this process's events: [`primed_generation`], the
    /// one derivation. `None` when `starttime` is unreadable ("no stamp": better unknown than
    /// wrong), which a lookup reads as "cannot tell".
    pub generation: Option<u64>,
    /// The parent pid, field 4 of `/proc/<pid>/stat`; `None` when `stat` is unreadable. The
    /// correlator reads it to recognise a service main that predates the agent (#52).
    pub ppid: Option<u32>,
}

/// Every running process, read from `/proc`, to seed the rule state with the facts the agent
/// missed by attaching late. Best effort: a process that vanishes mid-scan is skipped.
#[must_use]
pub fn read_seed_processes() -> Vec<SeedProcess> {
    let Ok(entries) = std::fs::read_dir("/proc") else {
        return Vec::new();
    };
    let mut processes = Vec::new();
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u32>().ok())
        else {
            continue;
        };
        let Ok(comm) = std::fs::read_to_string(entry.path().join("comm")) else {
            continue;
        };
        let image = std::fs::read_link(entry.path().join("exe"))
            .ok()
            .map(|exe| exe.to_string_lossy().into_owned())
            .filter(|exe| !exe.is_empty() && !exe.ends_with(" (deleted)"));
        let stat = std::fs::read_to_string(entry.path().join("stat")).ok();
        let generation = stat
            .as_deref()
            .map(primed_generation)
            .filter(|generation| *generation != 0);
        let ppid = stat
            .as_deref()
            .and_then(parse_stat_ppid_comm)
            .map(|(ppid, _)| ppid);
        processes.push(SeedProcess {
            pid,
            comm: comm.trim_end().to_string(),
            image,
            generation,
            ppid,
        });
    }
    processes
}

/// `starttime` (field 22 of `/proc/<pid>/stat`: clock ticks since boot at which the
/// process started), the identity stamp for a process that predates the agent
/// (issue #519). Fields after the closing `)` are counted from the state (field 3):
/// `starttime` is the 20th of them.
pub(crate) fn parse_stat_starttime(stat: &str) -> Option<u64> {
    let close = stat.rfind(')')?;
    stat.get(close + 1..)?
        .split_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use sensor_linux_wire::{ARGV_HEAD_BYTES, ARGV_TAIL_BYTES, ARGV_WINDOW_BYTES, ExecArgv};

    use super::{
        argv_from_windows, confirmed_realpath, is_proc_exit_race, parse_proc_cmdline,
        parse_proc_environ_security, parse_stat_ppid_comm, parse_stat_starttime, primed_generation,
        read_cmdline_file, read_exec_realpath, read_proc_images, read_seed_processes,
    };

    /// Writes `blob` to a fresh file under the temp dir and returns its path.
    fn cmdline_file(name: &str, blob: &[u8]) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "sensor-linux-cmdline-{}-{name}",
            std::process::id()
        ));
        std::fs::write(&path, blob).expect("write the test cmdline file");
        path
    }

    fn read_and_bound(name: &str, blob: &[u8]) -> (Vec<String>, bool) {
        let path = cmdline_file(name, blob);
        let mut argv = read_cmdline_file(path.to_str().expect("utf-8 temp path"))
            .expect("read the test cmdline file");
        std::fs::remove_file(&path).ok();
        let cut = schema::bound_argv(&mut argv);
        (argv, cut)
    }

    #[test]
    fn a_cmdline_one_short_token_past_an_exact_fit_is_read_far_enough_to_be_flagged() {
        // `<BUDGET-1 bytes>\0x\0`: the first token alone costs exactly the budget.
        // A read capped at BUDGET bytes (an off-by-one) would stop on its NUL, see an
        // argv that fits and never flag the trailing `x`.
        let mut blob = vec![b'a'; schema::ARGV_CAPTURE_BUDGET - 1];
        blob.extend_from_slice(b"\0x\0");
        let (argv, cut) = read_and_bound("over", &blob);
        assert!(cut, "an argv one token past the budget must be flagged");
        assert_eq!(argv.len(), 1);
    }

    #[test]
    fn a_cmdline_that_fits_the_budget_exactly_is_read_whole_and_not_flagged() {
        let mut blob = vec![b'a'; schema::ARGV_CAPTURE_BUDGET - 1];
        blob.push(0);
        let (argv, cut) = read_and_bound("exact", &blob);
        assert!(!cut);
        assert_eq!(argv[0].len(), schema::ARGV_CAPTURE_BUDGET - 1);
    }

    #[test]
    fn stat_starttime_is_the_twentieth_field_after_the_comm() {
        // Real shape: state ppid pgrp session tty tpgid flags minflt cminflt majflt
        // cmajflt utime stime cutime cstime priority nice threads itrealvalue starttime
        let stat =
            "123 (bash) S 1 123 123 34816 123 4194304 100 0 0 0 1 2 0 0 20 0 1 0 98765 1000 200";
        assert_eq!(parse_stat_starttime(stat), Some(98765));
    }

    #[test]
    fn stat_starttime_survives_a_comm_with_spaces_and_parens() {
        let stat = "7 (a ) b) S 1 7 7 0 -1 4194304 0 0 0 0 0 0 0 0 20 0 1 0 42 0 0";
        assert_eq!(parse_stat_starttime(stat), Some(42));
    }

    #[test]
    fn stat_starttime_rejects_a_truncated_or_malformed_line() {
        assert_eq!(parse_stat_starttime("1 (x) S 0 1 1"), None);
        assert_eq!(parse_stat_starttime("not a stat line"), None);
        let stat = "1 (x) S 0 1 1 0 0 0 0 0 0 0 0 0 0 0 20 0 1 0 notanumber 0 0";
        assert_eq!(parse_stat_starttime(stat), None);
    }

    fn windows<'a>(total: usize, head: &'a [u8], tail: &'a [u8]) -> ExecArgv<'a> {
        ExecArgv {
            total: u32::try_from(total).unwrap(),
            head,
            tail,
        }
    }

    #[test]
    fn a_block_that_fits_the_window_is_the_whole_argv_with_nothing_omitted() {
        let block = b"systemctl\0stop\0osqueryd\0";
        let got = argv_from_windows(&windows(block.len(), block, b""));
        assert_eq!(got.argv, ["systemctl", "stop", "osqueryd"]);
        assert_eq!(got.omitted_bytes, Some(0));
    }

    /// The argv-window design's padding case: a payload at the end of a long `sh -c` argument is
    /// still seen,
    /// and the cut argument is kept as two partial tokens instead of being dropped.
    #[test]
    fn a_payload_after_padding_is_kept_in_the_tail_and_the_middle_is_counted() {
        let mut block = b"sh\0-c\0".to_vec();
        block.extend(std::iter::repeat_n(b'A', 3 * ARGV_WINDOW_BYTES));
        block.extend_from_slice(b"; run-the-payload\0");
        let (head, tail) = (
            &block[..ARGV_HEAD_BYTES],
            &block[block.len() - ARGV_TAIL_BYTES..],
        );
        let got = argv_from_windows(&windows(block.len(), head, tail));
        assert_eq!(got.argv[..2], ["sh", "-c"]);
        assert_eq!(
            got.argv.len(),
            4,
            "head and tail stay separate tokens: {:?}",
            got.argv
        );
        assert!(got.argv[2].bytes().all(|b| b == b'A'));
        assert!(got.argv[3].ends_with("; run-the-payload"));
        assert_eq!(
            got.omitted_bytes,
            Some(u32::try_from(block.len() - ARGV_WINDOW_BYTES).unwrap())
        );
    }

    #[test]
    fn a_tail_that_starts_on_a_separator_does_not_invent_an_empty_argument() {
        let got = argv_from_windows(&windows(2000, b"a\0b", b"\0c\0"));
        assert_eq!(got.argv, ["a", "b", "c"]);
    }

    #[test]
    fn an_empty_argument_inside_a_window_is_kept() {
        let block = b"printf\0\0x\0";
        let got = argv_from_windows(&windows(block.len(), block, b""));
        assert_eq!(got.argv, ["printf", "", "x"]);
    }

    #[test]
    fn a_failed_tail_read_keeps_the_head_and_counts_everything_after_it() {
        let head = b"python3\0-c\0impo";
        let got = argv_from_windows(&windows(5000, head, b""));
        assert_eq!(got.argv, ["python3", "-c", "impo"]);
        assert_eq!(
            got.omitted_bytes,
            Some(u32::try_from(5000 - head.len()).unwrap())
        );
    }

    #[test]
    fn cmdline_splits_on_nul_and_drops_trailing_empty() {
        assert_eq!(
            parse_proc_cmdline(b"curl\0-o\0/tmp/x\0"),
            ["curl", "-o", "/tmp/x"]
        );
    }

    #[test]
    fn cmdline_without_trailing_nul() {
        // The kernel normally NUL-terminates the last arg, but be liberal.
        assert_eq!(parse_proc_cmdline(b"ls\0-la"), ["ls", "-la"]);
    }

    #[test]
    fn cmdline_empty_for_kernel_thread_or_dead_process() {
        assert!(parse_proc_cmdline(b"").is_empty());
        assert!(parse_proc_cmdline(b"\0").is_empty());
    }

    #[test]
    fn cmdline_keeps_interior_empty_argument() {
        assert_eq!(parse_proc_cmdline(b"sh\0\0-c\0"), ["sh", "", "-c"]);
    }

    #[test]
    fn cmdline_non_utf8_is_lossy_not_fatal() {
        let out = parse_proc_cmdline(b"\xff\xfe\0-x\0");
        assert_eq!(out.len(), 2);
        assert!(out[0].contains('\u{fffd}'));
        assert_eq!(out[1], "-x");
    }

    #[test]
    fn proc_exit_race_is_silent_for_enoent_and_esrch_only() {
        use std::io::{Error, ErrorKind};
        // open() on a dead pid — mapped to NotFound
        assert!(is_proc_exit_race(&Error::from(ErrorKind::NotFound)));
        // read() losing the task mid-flight — ESRCH, which std::io leaves Uncategorized
        assert!(is_proc_exit_race(&Error::from_raw_os_error(libc::ESRCH)));
        // a real capture gap on some kernel must still get logged
        assert!(!is_proc_exit_race(&Error::from_raw_os_error(libc::EACCES)));
        assert!(!is_proc_exit_race(&Error::from_raw_os_error(libc::EIO)));
    }

    #[test]
    fn stat_simple() {
        let stat = "1234 (bash) S 1000 1234 1234 34816 1789 4194304 ...";
        assert_eq!(parse_stat_ppid_comm(stat), Some((1000, "bash")));
    }

    #[test]
    fn stat_comm_with_spaces_and_parens() {
        // The kernel does not sanitise comm; `)` and spaces inside it are why the
        // fields are read from the last `)`, not by splitting the whole line.
        let stat = "42 (a ) b) S 7 42 42 0 -1 4194560 100 0 0 0";
        assert_eq!(parse_stat_ppid_comm(stat), Some((7, "a ) b")));
    }

    #[test]
    fn stat_kernel_thread_ppid_zero() {
        let stat = "2 (kthreadd) S 0 0 0 0 -1 2129984 0 0";
        assert_eq!(parse_stat_ppid_comm(stat), Some((0, "kthreadd")));
    }

    #[test]
    fn stat_garbage_is_none() {
        assert_eq!(parse_stat_ppid_comm("not a stat line"), None);
        assert_eq!(parse_stat_ppid_comm("123 (x) S notanumber"), None);
    }

    #[test]
    fn environ_keeps_only_allowlisted_names() {
        let blob = b"LD_PRELOAD=/tmp/evil.so\0HOME=/root\0PATH=/usr/bin\0LD_AUDIT=/tmp/audit.so\0";
        assert_eq!(
            parse_proc_environ_security(blob),
            [
                ("LD_PRELOAD".to_string(), "/tmp/evil.so".to_string()),
                ("LD_AUDIT".to_string(), "/tmp/audit.so".to_string()),
            ]
        );
    }

    #[test]
    fn environ_plain_exec_carries_nothing() {
        let blob = b"HOME=/root\0PATH=/usr/bin\0SHELL=/bin/bash\0";
        assert!(parse_proc_environ_security(blob).is_empty());
    }

    #[test]
    fn environ_all_five_names_captured() {
        let blob = b"LD_PRELOAD=/tmp/a.so\0LD_LIBRARY_PATH=/tmp/lib\0LD_AUDIT=/tmp/b.so\0LD_DEBUG_OUTPUT=/tmp/dbg\0GLIBC_TUNABLES=glibc.malloc.check=1\0";
        assert_eq!(
            parse_proc_environ_security(blob),
            [
                ("LD_PRELOAD".to_string(), "/tmp/a.so".to_string()),
                ("LD_LIBRARY_PATH".to_string(), "/tmp/lib".to_string()),
                ("LD_AUDIT".to_string(), "/tmp/b.so".to_string()),
                ("LD_DEBUG_OUTPUT".to_string(), "/tmp/dbg".to_string()),
                (
                    "GLIBC_TUNABLES".to_string(),
                    "glibc.malloc.check=1".to_string()
                ),
            ]
        );
    }

    #[test]
    fn environ_empty_or_no_nul_is_empty() {
        assert!(parse_proc_environ_security(b"").is_empty());
        assert!(parse_proc_environ_security(b"\0").is_empty());
    }

    #[test]
    fn environ_entry_without_equals_is_skipped() {
        // Not expected from a real environment, but procfs guarantees nothing —
        // a malformed entry must not panic or produce a bogus pair.
        let blob = b"LD_PRELOAD\0LD_AUDIT=/tmp/b.so\0";
        assert_eq!(
            parse_proc_environ_security(blob),
            [("LD_AUDIT".to_string(), "/tmp/b.so".to_string())]
        );
    }

    #[test]
    fn the_running_test_process_is_among_the_primed_images_with_a_primed_stamp() {
        let images = read_proc_images(usize::MAX);
        let own = images
            .iter()
            .find(|p| p.pid == std::process::id())
            .expect("this process is listed");
        assert_ne!(own.generation & sensor_linux_wire::PRIMED_GENERATION_BIT, 0);
        assert_eq!(
            std::path::Path::new(&own.image),
            std::env::current_exe().unwrap().as_path()
        );
        // The test harness runs with its own path as argv[0]: the primed command line is the
        // one a child of this process would be told its parent ran.
        let argv0 = std::env::args().next().unwrap();
        assert!(own.cmdline.starts_with(&argv0), "{}", own.cmdline);
        assert!(own.cmdline.len() <= crate::parent_image::PARENT_CMDLINE_CACHE_BYTES);
    }

    #[test]
    fn a_seeded_process_carries_the_stamp_the_sensor_gives_its_events() {
        // The seed and the sensor's priming (`PROC_LINEAGE`, parent images) must agree, or a
        // seeded fact would match nothing: same pid, same `primed_generation` of its stat.
        let own = std::process::id();
        let seeded = read_seed_processes()
            .into_iter()
            .find(|p| p.pid == own)
            .expect("this process is listed");
        let stat = std::fs::read_to_string("/proc/self/stat").unwrap();
        assert_eq!(seeded.generation, Some(primed_generation(&stat)));
        let (ppid, _) = parse_stat_ppid_comm(&stat).expect("own stat parses");
        assert_eq!(seeded.ppid, Some(ppid));
        let primed = read_proc_images(usize::MAX)
            .into_iter()
            .find(|p| p.pid == own)
            .unwrap();
        assert_eq!(seeded.generation, Some(primed.generation));
        assert_eq!(seeded.image.as_deref(), Some(primed.image.as_str()));
        let expected_comm = std::fs::read_to_string("/proc/self/comm").unwrap();
        assert_eq!(seeded.comm, expected_comm.trim_end());
    }

    #[test]
    fn priming_images_stops_at_its_limit() {
        assert!(read_proc_images(1).len() <= 1);
    }

    #[test]
    fn a_primed_stamp_needs_a_readable_starttime() {
        assert_eq!(primed_generation("1 (x) S 0 1 1"), 0);
        let stat = "42 (bash) S 1 42 42 0 -1 4194560 100 0 0 0 1 1 0 0 20 0 1 0 98765 1 1 0";
        assert_eq!(
            primed_generation(stat),
            98765 | sensor_linux_wire::PRIMED_GENERATION_BIT
        );
    }

    #[test]
    fn a_resolved_image_the_exec_path_agrees_with_is_kept() {
        // The venv shape: the exec path is the symlink, `/proc/<pid>/exe` its target.
        let resolve = |_: &std::path::Path| Some(std::path::PathBuf::from("/usr/bin/python3.11"));
        assert_eq!(
            confirmed_realpath(
                "/tmp/vp/bin/python",
                std::path::Path::new("/usr/bin/python3.11"),
                resolve
            )
            .as_deref(),
            Some("/usr/bin/python3.11")
        );
    }

    #[test]
    fn a_resolved_image_the_exec_path_disagrees_with_is_dropped() {
        // The process re-exec'd (or the link was re-pointed) after the exec this event
        // describes: `/proc/<pid>/exe` names one file, the exec path now resolves to another.
        let resolve = |_: &std::path::Path| Some(std::path::PathBuf::from("/tmp/evil"));
        assert_eq!(
            confirmed_realpath(
                "/tmp/vp/bin/python",
                std::path::Path::new("/usr/bin/python3.11"),
                resolve
            ),
            None
        );
        // An exec path that no longer resolves at all.
        assert_eq!(
            confirmed_realpath(
                "/tmp/vp/bin/python",
                std::path::Path::new("/usr/bin/python3.11"),
                |_: &std::path::Path| None
            ),
            None
        );
    }

    #[test]
    fn a_resolved_image_that_adds_nothing_or_cannot_be_trusted_is_dropped() {
        let same = |_: &std::path::Path| Some(std::path::PathBuf::from("/usr/bin/python3.11"));
        // Not a symlink: the exec path is the image.
        assert_eq!(
            confirmed_realpath(
                "/usr/bin/python3.11",
                std::path::Path::new("/usr/bin/python3.11"),
                same
            ),
            None
        );
        // A relative exec path cannot be resolved from the agent's working directory.
        assert_eq!(
            confirmed_realpath(
                "bin/python",
                std::path::Path::new("/usr/bin/python3.11"),
                same
            ),
            None
        );
        // The image was deleted after it ran: the kernel appends a marker, it is not a path.
        let gone =
            |_: &std::path::Path| Some(std::path::PathBuf::from("/usr/bin/python3.11 (deleted)"));
        assert_eq!(
            confirmed_realpath(
                "/tmp/vp/bin/python",
                std::path::Path::new("/usr/bin/python3.11 (deleted)"),
                gone
            ),
            None
        );
    }

    #[test]
    fn a_symlinked_exec_path_resolves_through_the_real_filesystem() {
        // This process's own image, reached through a symlink: `/proc/self/exe` is what the
        // kernel resolved, the symlink is what an exec would have reported.
        let exe = std::fs::read_link("/proc/self/exe").expect("own exe");
        let dir = tempfile::tempdir().expect("tempdir");
        let link = dir.path().join("python");
        std::os::unix::fs::symlink(&exe, &link).expect("symlink");
        let expected = std::fs::canonicalize(&exe).expect("canonicalize");
        assert_eq!(
            confirmed_realpath(link.to_str().expect("utf-8"), &exe, |p| {
                std::fs::canonicalize(p).ok()
            })
            .as_deref(),
            expected.to_str()
        );
        // The same pid, a path that is not a link to this image: nothing to add.
        assert_eq!(
            read_exec_realpath(std::process::id(), exe.to_str().expect("utf-8")),
            None
        );
        // The same pid, the symlink as the exec path: its mount namespace is ours.
        assert_eq!(
            read_exec_realpath(std::process::id(), link.to_str().expect("utf-8")).as_deref(),
            expected.to_str()
        );
    }
}

#[cfg(test)]
mod exec_env_tests {
    use sensor_linux_wire::{
        ENV_FLAG_INCOMPLETE, ENV_FLAG_REPEATED_SHIFT, ENV_FLAG_SCANNED, ENV_SLOT_BYTES, ExecEvent,
        parse_exec_record,
    };

    use super::{SECURITY_ENV_NAMES, exec_env_security};

    /// A pid that cannot exist: `/proc/<pid>/environ` is then unreadable, so only the kernel
    /// bytes are in play.
    const NO_SUCH_PID: u32 = u32::MAX;

    /// The record the probe writes for `values` (name id, value) found by a scan with `flags`.
    fn record(flags: u8, values: &[(u8, &[u8])]) -> Vec<u8> {
        let fixed = std::mem::size_of::<ExecEvent>();
        let mut bytes = vec![0u8; fixed];
        bytes[std::mem::offset_of!(ExecEvent, env_count)] = values.len() as u8;
        bytes[std::mem::offset_of!(ExecEvent, env_flags)] = flags;
        for (k, (id, value)) in values.iter().enumerate() {
            bytes[std::mem::offset_of!(ExecEvent, env_ids) + k] = *id;
            // The slot holds the whole `NAME=value` entry the probe copied.
            let mut entry = SECURITY_ENV_NAMES[usize::from(*id)].as_bytes().to_vec();
            entry.push(b'=');
            entry.extend_from_slice(value);
            let mut slot = vec![0u8; ENV_SLOT_BYTES];
            slot[..entry.len()].copy_from_slice(&entry);
            bytes.extend_from_slice(&slot);
        }
        bytes
    }

    fn security(flags: u8, values: &[(u8, &[u8])]) -> Vec<(String, String)> {
        let rec = record(flags, values);
        let (_, _, env) = parse_exec_record(&rec).unwrap();
        exec_env_security(NO_SUCH_PID, &env)
    }

    #[test]
    fn a_scan_gives_its_values_without_proc() {
        assert_eq!(
            security(ENV_FLAG_SCANNED, &[(0, b"/tmp/x.so"), (2, b"/tmp/a.so")]),
            vec![
                ("LD_PRELOAD".to_string(), "/tmp/x.so".to_string()),
                ("LD_AUDIT".to_string(), "/tmp/a.so".to_string()),
            ]
        );
    }

    #[test]
    fn a_scan_that_found_nothing_is_an_empty_environment_not_a_fallback() {
        // Scanned and clean: `/proc` is not consulted (the pid here cannot be read anyway, so this
        // pins the empty answer; the missing read is the point of the probe).
        assert!(security(ENV_FLAG_SCANNED, &[]).is_empty());
    }

    #[test]
    fn no_scan_falls_back_to_proc() {
        // A process that is gone gives nothing from `/proc` either: the fallback is empty, not an error.
        assert!(security(0, &[]).is_empty());
    }

    #[test]
    fn an_incomplete_scan_keeps_what_it_found() {
        let got = security(ENV_FLAG_SCANNED | ENV_FLAG_INCOMPLETE, &[(0, b"/tmp/x.so")]);
        assert_eq!(
            got,
            vec![("LD_PRELOAD".to_string(), "/tmp/x.so".to_string())]
        );
    }

    #[test]
    fn a_name_set_more_than_once_is_reported_next_to_its_captured_value() {
        // The probe keeps the last value and sets the name's bit: the loaders disagree on which
        // occurrence counts, so the exec must not read as clean.
        let flags = ENV_FLAG_SCANNED | (1 << ENV_FLAG_REPEATED_SHIFT);
        assert_eq!(
            security(flags, &[(0, b"/usr/lib64/libm.so.6")]),
            vec![
                ("LD_PRELOAD".to_string(), "/usr/lib64/libm.so.6".to_string()),
                (
                    "LD_PRELOAD".to_string(),
                    schema::ENV_VALUE_REPEATED.to_string()
                ),
            ]
        );
        // The bit of another name does not mark this one.
        let flags = ENV_FLAG_SCANNED | (1 << (ENV_FLAG_REPEATED_SHIFT + 2));
        let got = security(flags, &[(0, b"/usr/lib64/libm.so.6")]);
        assert!(got.contains(&(
            "LD_AUDIT".to_string(),
            schema::ENV_VALUE_REPEATED.to_string()
        )));
        assert!(!got.contains(&(
            "LD_PRELOAD".to_string(),
            schema::ENV_VALUE_REPEATED.to_string()
        )));
    }

    #[test]
    fn a_value_cut_at_its_slot_ends_with_the_cut_marker() {
        let mut rec = record(ENV_FLAG_SCANNED, &[(0, b"/usr/lib64/a.so"), (2, b"/b.so")]);
        // Entry 0 filled its slot and was cut; entry 1 was not.
        rec[std::mem::offset_of!(ExecEvent, env_trunc)] = 0b01;
        let (_, _, env) = parse_exec_record(&rec).unwrap();
        let got = exec_env_security(NO_SUCH_PID, &env);
        assert_eq!(
            got,
            vec![
                (
                    "LD_PRELOAD".to_string(),
                    format!("/usr/lib64/a.so{}", schema::ENV_VALUE_CUT)
                ),
                ("LD_AUDIT".to_string(), "/b.so".to_string()),
            ]
        );
    }

    #[test]
    fn a_non_utf8_value_is_kept_lossily() {
        let got = security(ENV_FLAG_SCANNED, &[(0, b"/tmp/\xff.so")]);
        assert_eq!(got.len(), 1);
        assert!(got[0].1.starts_with("/tmp/") && got[0].1.ends_with(".so"));
    }
}
