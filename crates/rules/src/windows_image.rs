//! A Windows image path read for the "is this exactly that system binary" question rules ask
//! of a process's full image: its components below the drive root, compared to a home.

/// The lowercase components of an absolute `<letter>:\...` path below its drive root, `\`
/// or `/` separated; `None` for anything else, and for a path with an empty, `.` or `..`
/// component, which no sensor-normalized image path has.
pub(crate) fn components_below_drive(path: &str) -> Option<Vec<String>> {
    let bytes = path.as_bytes();
    if bytes.len() < 3 || !bytes[0].is_ascii_alphabetic() || bytes[1] != b':' {
        return None;
    }
    if bytes[2] != b'\\' && bytes[2] != b'/' {
        return None;
    }
    let parts: Vec<String> = path[3..]
        .split(['\\', '/'])
        .map(str::to_ascii_lowercase)
        .collect();
    if parts
        .iter()
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return None;
    }
    Some(parts)
}

/// Whether `parts` is exactly `home` (`*` matching any one component).
pub(crate) fn matches_home(parts: &[String], home: &[&str]) -> bool {
    parts.len() == home.len()
        && parts
            .iter()
            .zip(home)
            .all(|(part, want)| *want == "*" || part == want)
}

/// Whether `path` is exactly `home` below its drive root, whatever the drive and case.
pub(crate) fn is_image_at(path: &str, home: &[&str]) -> bool {
    components_below_drive(path).is_some_and(|parts| matches_home(&parts, home))
}
