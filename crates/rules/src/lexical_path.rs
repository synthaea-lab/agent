//! A path read the way the kernel resolves it for the cheap aliases a sensor reports verbatim:
//! empty and `.` segments dropped (`//sys/fs//cgroup/./x`), `..` popping the segment before it
//! (`/sys/fs/../fs/cgroup/x`), and `/proc/<pid>/root/<path>` read as `<path>`. Lexical only: a
//! symlink is not followed, so a path through one is read as written.

/// The segments of `path`, absolute or relative, with `.`, `..` and empty segments resolved.
pub(crate) fn lexical_segments(path: &str) -> Vec<&str> {
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            other => segments.push(other),
        }
    }
    segments
}

/// Whether reading the relative `path` lexically climbs above its own start: a `..` with no
/// segment left to pop (`../x`, `./../x`, `a/../../x`). The kernel then resolves it above the
/// unknown working directory, toward `/`.
pub(crate) fn climbs_above_start(path: &str) -> bool {
    let mut depth = 0usize;
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => match depth.checked_sub(1) {
                Some(up) => depth = up,
                None => return true,
            },
            _ => depth += 1,
        }
    }
    false
}

fn is_proc_pid_token(segment: &str) -> bool {
    segment == "self"
        || segment == "thread-self"
        || (!segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit()))
}

/// The segments of the absolute path `path` names, read the way the kernel walks it, or `None`
/// for a relative path. A `/proc/<pid>/root`, `/proc/self/root`, `/proc/thread-self/root` or
/// `/proc/<pid>/task/<tid>/root` link is `/` wherever it is reached, so it is removed as it is
/// met, before any later `..` is read: `/proc/self/root/../etc/x` is `/etc/x`, not
/// `/proc/self/etc/x`.
pub(crate) fn absolute_segments(path: &str) -> Option<Vec<&str>> {
    walk_absolute(path).map(|walk| walk.segments)
}

/// Whether the absolute `path` reaches a file through a `/proc/<pid>/root` link (any of the
/// forms [`absolute_segments`] removes). Such a path is never what a program saving a file in
/// place writes.
pub(crate) fn crosses_proc_root_alias(path: &str) -> bool {
    walk_absolute(path).is_some_and(|walk| walk.crossed_proc_root)
}

struct AbsoluteWalk<'a> {
    segments: Vec<&'a str>,
    crossed_proc_root: bool,
    through_unresolved_alias: bool,
}

fn walk_absolute(path: &str) -> Option<AbsoluteWalk<'_>> {
    if !path.starts_with('/') {
        return None;
    }
    let mut segments: Vec<&str> = Vec::new();
    let mut crossed_proc_root = false;
    let mut through_unresolved_alias = false;
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                if is_unresolved_alias_link(&segments) {
                    through_unresolved_alias = true;
                }
                segments.pop();
            }
            other => {
                if is_unresolved_alias_link(&segments) {
                    through_unresolved_alias = true;
                }
                segments.push(other);
                if is_proc_root_link(&segments) {
                    segments.clear();
                    crossed_proc_root = true;
                }
            }
        }
    }
    Some(AbsoluteWalk {
        segments,
        crossed_proc_root,
        through_unresolved_alias,
    })
}

/// `proc/<pid>/root` or `proc/<pid>/task/<tid>/root`, the whole of `segments`.
fn is_proc_root_link(segments: &[&str]) -> bool {
    match segments {
        ["proc", pid, "root"] => is_proc_pid_token(pid),
        ["proc", pid, "task", tid, "root"] => is_proc_pid_token(pid) && is_number(tid),
        _ => false,
    }
}

/// A link whose target the rules cannot know: `/proc/<pid>/cwd`, `/proc/<pid>/fd/<n>`,
/// `/proc/<pid>/task/<tid>/{cwd,fd/<n>}`, `/dev/fd/<n>`, or `/dev/std{in,out,err}`.
fn is_unresolved_alias_link(segments: &[&str]) -> bool {
    match segments {
        ["proc", pid, "cwd"] => is_proc_pid_token(pid),
        ["proc", pid, "fd", fd] => is_proc_pid_token(pid) && is_number(fd),
        ["proc", pid, "task", tid, "cwd"] => is_proc_pid_token(pid) && is_number(tid),
        ["proc", pid, "task", tid, "fd", fd] => {
            is_proc_pid_token(pid) && is_number(tid) && is_number(fd)
        }
        ["dev", "fd", fd] => is_number(fd),
        ["dev", "stdin" | "stdout" | "stderr"] => true,
        _ => false,
    }
}

fn is_number(segment: &str) -> bool {
    !segment.is_empty() && segment.bytes().all(|b| b.is_ascii_digit())
}

/// Whether the raw absolute `path` continues below a link whose target the rules cannot know:
/// a process's working directory (`/proc/<pid>/cwd/`), or one of its descriptors
/// (`/proc/<pid>/fd/<n>/`, `/dev/fd/<n>/`, `/dev/stdin/`, …). Detected during the walk before
/// any later `..` pops the link segment, so `/proc/self/cwd/../etc/cron.d/x` is still marked
/// unresolved.
pub(crate) fn through_unresolved_alias(path: &str) -> bool {
    walk_absolute(path).is_some_and(|walk| walk.through_unresolved_alias)
}

/// Lexically normalizes a POSIX `/`-separated path: collapses empty and `.` segments,
/// resolves `..`, and strips `/proc/<pid>/root/` or `/proc/self/root/` aliases on absolute
/// paths. Non-POSIX paths without `/` (e.g. bare filenames or Windows `\` paths) are
/// returned unchanged.
pub(crate) fn normalize_lexical_path(path: &str) -> String {
    if !path.contains('/') {
        return path.to_string();
    }
    if let Some(segments) = absolute_segments(path) {
        let mut out = format!("/{}", segments.join("/"));
        if path.ends_with('/') && !segments.is_empty() {
            out.push('/');
        }
        return out;
    }
    let segments = lexical_segments(path);
    let mut out = segments.join("/");
    if path.ends_with('/') && !segments.is_empty() {
        out.push('/');
    }
    out
}

/// The normalized parent directory of an absolute POSIX path, or `None` for relative paths
/// or `/`. Used by `check_persistence_rename` so atomic saves inside the same directory
/// suppress duplicate alerts while renames from `/tmp/etc/cron.d/x` to `/etc/cron.d/x` alert.
pub(crate) fn normalized_parent(path: &str) -> Option<String> {
    let segments = absolute_segments(path)?;
    let (_, parent) = segments.split_last()?;
    Some(format!("/{}", parent.join("/")))
}

#[cfg(test)]
mod tests {
    use super::{absolute_segments, lexical_segments};

    #[test]
    fn a_proc_root_link_is_the_root_even_before_a_dotdot() {
        for (path, want) in [
            ("/proc/self/root/../etc/x", vec!["etc", "x"]),
            ("/proc/1/root/./../../etc/x", vec!["etc", "x"]),
            ("/proc/self/root/proc/2/task/3/root/etc/x", vec!["etc", "x"]),
            ("/proc/self/x/../root/etc/x", vec!["etc", "x"]),
            (
                "/etc/proc/self/root/x",
                vec!["etc", "proc", "self", "root", "x"],
            ),
        ] {
            assert_eq!(super::absolute_segments(path), Some(want), "{path}");
        }
        assert!(super::crosses_proc_root_alias(
            "/proc/4242/root/etc/cron.d/x"
        ));
        assert!(!super::crosses_proc_root_alias("/etc/cron.d/x"));
        assert!(!super::crosses_proc_root_alias("/etc/proc/self/root/x"));
    }

    #[test]
    fn a_path_below_a_cwd_or_descriptor_link_is_unresolved() {
        for path in [
            "/proc/1/cwd/etc/x",
            "/proc/self/fd/3/x",
            "/proc/thread-self/cwd/x",
            "/proc/1/task/2/fd/3/x",
            "/dev/fd/3/x",
            "/dev/stdin/x",
            // A `..` right after the alias traverses relative to its unknown target.
            "/proc/self/cwd/../etc/cron.d/x",
            "/proc/self/fd/3/../../etc/sudoers.d/x",
            "/dev/fd/3/../etc/cron.d/x",
        ] {
            assert!(super::through_unresolved_alias(path), "{path}");
        }
        // The link itself (a descriptor read through `/dev/fd/63`) and ordinary paths are not.
        for path in [
            "/proc/1/cwd",
            "/proc/self/fd/3",
            "/dev/fd/63",
            "/dev/fd/notanumber/x",
            "/etc/cron.d/x",
            "/proc/1/status",
        ] {
            assert!(!super::through_unresolved_alias(path), "{path}");
        }
    }

    #[test]
    fn a_relative_path_climbs_above_its_start_only_when_a_dotdot_has_nothing_to_pop() {
        for path in ["../x", "./../x", "a/../../x", "a/./../.././b", ".."] {
            assert!(super::climbs_above_start(path), "{path}");
        }
        for path in [
            "x",
            "./x",
            "a/../x",
            "a/b/../../x",
            "a/..",
            ".hidden/x",
            "..x/y",
        ] {
            assert!(!super::climbs_above_start(path), "{path}");
        }
    }

    #[test]
    fn dot_dot_and_empty_segments_resolve_as_the_kernel_resolves_them() {
        assert_eq!(
            lexical_segments("//sys/fs/../fs//cgroup/./x"),
            ["sys", "fs", "cgroup", "x"]
        );
    }

    #[test]
    fn a_relative_path_keeps_its_segments_but_has_no_absolute_form() {
        assert_eq!(
            lexical_segments("x.service/memory.max"),
            ["x.service", "memory.max"]
        );
        assert_eq!(absolute_segments("x.service/memory.max"), None);
    }

    #[test]
    fn a_proc_root_alias_reads_as_the_path_it_reaches() {
        for path in ["/proc/self/root/etc/shadow", "/proc/42/root/etc/shadow"] {
            assert_eq!(
                absolute_segments(path),
                Some(vec!["etc", "shadow"]),
                "{path}"
            );
        }
        assert_eq!(
            absolute_segments("/proc/abc/root/etc/shadow"),
            Some(vec!["proc", "abc", "root", "etc", "shadow"])
        );
    }
}
