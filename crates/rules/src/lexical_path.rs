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

/// The segments of the absolute path `path` names, with any nested `/proc/<pid>/root/`,
/// `/proc/self/root/`, `/proc/thread-self/root/`, and `/proc/<pid>/task/<tid>/root/`
/// aliases removed, or `None` for a relative path.
pub(crate) fn absolute_segments(path: &str) -> Option<Vec<&str>> {
    if !path.starts_with('/') {
        return None;
    }
    let segments = lexical_segments(path);
    let mut slice = segments.as_slice();
    loop {
        if let ["proc", pid, "root", rest @ ..] = slice
            && is_proc_pid_token(pid)
        {
            slice = rest;
            continue;
        }
        if let ["proc", pid, "task", tid, "root", rest @ ..] = slice
            && is_proc_pid_token(pid)
            && !tid.is_empty()
            && tid.bytes().all(|b| b.is_ascii_digit())
        {
            slice = rest;
            continue;
        }
        break;
    }
    Some(slice.to_vec())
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
