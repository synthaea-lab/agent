//! File records: opens, writes, renames, metadata changes and mounts.

use schema::{
    ContainerContext, Event, FileChmodEvent, FileChownEvent, FileDeleteEvent, FileLinkEvent,
    FileOpenEvent, FileRemovexattrEvent, FileRenameEvent, FileSetxattrEvent, FileWriteEvent,
    LinkKind, MountEvent,
};
use sensor_linux_wire as wire;

use super::{meta, process::exe_path_for_pid};

/// The bits a Linux `open(2)` flag word can carry. Every `O_*` flag of the kernel's
/// `VALID_OPEN_FLAGS` sits below `0x0080_0000` (the highest, `__O_TMPFILE`, is `0x0040_0000` in
/// asm-generic `fcntl.h`, which `x86_64` and `aarch64` use). `open` and `openat` ignore any other bit
/// without an error, and the probe records the argument as passed, so a process could set the
/// synthetic `schema::FLAG_*` bits that other sources use to mark a persistence or tamper fact on
/// a `FileOpenEvent`, and raise those alerts at will: measured from uid 1000, `0x4000_0000` raised
/// T1543.002 and `0x1000_0000` T1543.003 (#1129).
pub(super) const OPEN_FLAGS_MASK: u32 = 0x007F_FFFF;

// Every synthetic flag is outside the mask, so no open can carry one. A new `FLAG_*` must be
// added here too.
const _: () = {
    let synthetic = [
        schema::FLAG_PERSISTENCE_ARTIFACT,
        schema::FLAG_PERSISTENCE_TASK_ARTIFACT,
        schema::FLAG_PERSISTENCE_TASK_ACTION_UNKNOWN,
        schema::FLAG_PERSISTENCE_ACCOUNT_ARTIFACT,
        schema::FLAG_PERSISTENCE_SYSTEMD_ARTIFACT,
        schema::FLAG_PERSISTENCE_BTM_ARTIFACT,
        schema::FLAG_APPLICATION_BLOCKED,
        schema::FLAG_PERSISTENCE_TASK_UPDATE_ARTIFACT,
    ];
    let mut i = 0;
    while i < synthetic.len() {
        assert!(
            synthetic[i] & OPEN_FLAGS_MASK == 0,
            "a synthetic FLAG_* bit is inside the open(2) flag mask"
        );
        i += 1;
    }
};

/// Maps a `wire::FileOpenEvent` to `Event::FileOpen`. A relative path is made absolute against the
/// directory the call named (`dfd`), so a path-prefix rule sees `/etc/cron.d/x` and not the bare
/// `x` of a write made after a `cd`. For `AT_FDCWD` the probe stored the working directory at the
/// open when it could (wire v31, [`probe_cwd`]), which is exact; otherwise, and for a directory
/// fd, the directory is read from `/proc` by [`resolve_dirfd_path`], which races the process (a
/// shell that already left the directory is joined to the wrong one). When `/proc` cannot answer
/// (the process has exited, the fd is closed or not a directory) the raw argument is kept, as
/// before. `flags`
/// is masked with `OPEN_FLAGS_MASK` so a process cannot forge the synthetic `schema::FLAG_*` bits (#1129).
/// `boot_epoch_offset_ns` converts the boot-relative timestamp to wall-clock; `container` is caller-resolved.
#[must_use]
pub fn file_open(
    event: &wire::FileOpenEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let raw = &event.path[..(event.path_len as usize).min(wire::MAX_PATH_LEN)];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let raw = &raw[..end];
    let path = match probe_cwd(event) {
        Some(cwd) if !raw.is_empty() && raw[0] != b'/' => {
            let relative = String::from_utf8_lossy(raw).into_owned();
            join_resolved(std::path::Path::new(&cwd), &relative).unwrap_or(relative)
        }
        _ => resolve_dirfd_path(event.meta.pid, event.dfd, raw),
    };
    Event::FileOpen(FileOpenEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        path,
        flags: event.flags & OPEN_FLAGS_MASK,
    })
}

/// The working directory the probe stored in the event (wire v31), as an absolute path, or `None`
/// when it stored none: the event is for a directory fd, the walk was not complete (a mount
/// below the root mount, a name that did not fit, more directories than slots), or the slots are
/// not what the probe writes (an empty name).
fn probe_cwd(event: &wire::FileOpenEvent) -> Option<String> {
    if event.dfd != AT_FDCWD || event.cwd & wire::OPEN_CWD_COMPLETE == 0 {
        return None;
    }
    let depth = (event.cwd & wire::OPEN_CWD_DEPTH_MASK) as usize;
    if depth > wire::OPEN_CWD_SLOTS {
        return None;
    }
    let mut cwd = String::new();
    // The slots hold the directory first and its parents after it: the path reads them backwards.
    for slot in (0..depth).rev() {
        let start = wire::OPEN_CWD_OFFSET + slot * wire::OPEN_CWD_SLOT_LEN;
        let bytes = &event.path[start..start + wire::OPEN_CWD_SLOT_LEN];
        let name = &bytes[..bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len())];
        if name.is_empty() {
            return None;
        }
        cwd.push('/');
        cwd.push_str(&String::from_utf8_lossy(name));
    }
    if cwd.is_empty() {
        cwd.push('/');
    }
    Some(cwd)
}

/// Maps a `wire::FileWriteEvent` to `Event::FileWrite`. `bytes_requested` is the `count` passed to
/// `write(2)` or `pwrite64(2)`, or the sum of the first vector lengths of `writev(2)`, `pwritev(2)`
/// and `pwritev2(2)`, not the bytes actually written: the event does not say which call it was. `boot_epoch_offset_ns` and `container` as in [`file_open`].
#[must_use]
pub fn file_write(
    event: &wire::FileWriteEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    Event::FileWrite(FileWriteEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        fd: event.fd,
        bytes_requested: event.bytes_requested,
    })
}

/// Maps a `wire::FileDeleteEvent` to `Event::FileDelete`. The path is the raw NUL-terminated argument, not resolved.
/// `boot_epoch_offset_ns` and `container` as in [`file_open`].
#[must_use]
pub fn file_delete(
    event: &wire::FileDeleteEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let raw = &event.path[..(event.path_len as usize).min(wire::MAX_PATH_LEN)];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Event::FileDelete(FileDeleteEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        path: String::from_utf8_lossy(&raw[..end]).into_owned(),
    })
}

/// Maps a `wire::FileRenameEvent` to `Event::FileRename`. Both paths are made absolute against the caller's
/// dirfd or cwd (#515) and `executable_path` is read from `/proc`, so this is not pure. `boot_epoch_offset_ns`
/// and `container` as in [`file_open`].
#[must_use]
pub fn file_rename(
    event: &wire::FileRenameEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let old_raw = &event.old_path[..(event.old_path_len as usize).min(wire::MAX_PATH_LEN)];
    let old_end = old_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(old_raw.len());
    let new_raw = &event.new_path[..(event.new_path_len as usize).min(wire::MAX_PATH_LEN)];
    let new_end = new_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(new_raw.len());
    let pid = event.meta.pid;
    Event::FileRename(FileRenameEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        old_path: resolve_dirfd_path(pid, event.old_dfd, &old_raw[..old_end]),
        new_path: resolve_dirfd_path(pid, event.new_dfd, &new_raw[..new_end]),
        exchange: wire::is_rename_exchange(event.flags),
        executable_path: exe_path_for_pid(pid),
    })
}

/// Maps a `wire::FileLinkEvent` to `Event::FileLink`. `link_path` is made absolute like a
/// rename's paths (#515). A hard link's `target` is too, against `target_dfd`. A symlink's
/// `target` is left exactly as the caller wrote it: the kernel resolves it from the link's own
/// directory when the link is followed, by whichever process follows it, so neither the creator's
/// working directory nor its `/proc/<pid>` aliases say anything about it
/// ([`schema::FileLinkEvent::resolved_target`] joins it to the link's directory when the rules ask).
/// `executable_path` is read from `/proc`, so this is not pure. `boot_epoch_offset_ns` and
/// `container` as in [`file_open`].
#[must_use]
pub fn file_link(
    event: &wire::FileLinkEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let target_raw = nul_terminated(&event.target, event.target_len);
    let link_raw = nul_terminated(&event.link_path, event.link_path_len);
    let pid = event.meta.pid;
    let (kind, target) = if event.kind == wire::LINK_KIND_HARDLINK {
        (
            LinkKind::Hardlink,
            resolve_dirfd_path(pid, event.target_dfd, target_raw),
        )
    } else {
        (
            LinkKind::Symlink,
            String::from_utf8_lossy(target_raw).into_owned(),
        )
    };
    Event::FileLink(FileLinkEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        kind,
        target,
        link_path: resolve_dirfd_path(pid, event.link_dfd, link_raw),
        executable_path: exe_path_for_pid(pid),
    })
}

/// The bytes of a probe's path buffer up to its length and its first NUL.
fn nul_terminated(buf: &[u8; wire::MAX_PATH_LEN], len: u16) -> &[u8] {
    let raw = &buf[..usize::from(len).min(wire::MAX_PATH_LEN)];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    &raw[..end]
}

/// `AT_FDCWD`: "relative to the current directory", what `rename(2)` implies and what
/// a `renameat` caller passes for the same.
pub(super) const AT_FDCWD: i32 = -100;

/// Turns a rename path the caller wrote relative to a directory fd into an absolute
/// one (#515), so path-prefix rules (`RANSOMWARE_EXCLUDED_PATH_PREFIXES`) can see it.
/// An absolute path is returned as it is (the kernel ignores the fd for those).
///
/// The directory comes from `/proc/<pid>/cwd` for `AT_FDCWD` and `/proc/<pid>/fd/<n>`
/// otherwise, read at *normalize* time. That races the process: a short-lived `mv`
/// that has already exited cannot be resolved, and neither can a directory fd that
/// was closed or whose directory was deleted. In every such case the raw relative
/// path is returned unchanged, which is exactly what the sensor reported before and
/// never a guessed directory: a wrong absolute path would be worse than a relative
/// one, because a prefix exclusion would then act on a place the rename never touched.
pub(super) fn resolve_dirfd_path(pid: u32, dfd: i32, raw: &[u8]) -> String {
    let path = String::from_utf8_lossy(raw).into_owned();
    if path.is_empty() {
        return path;
    }
    if path.starts_with('/') {
        return resolve_proc_alias_path(pid, &path).unwrap_or(path);
    }
    let link = if dfd == AT_FDCWD {
        format!("/proc/{pid}/cwd")
    } else if dfd >= 0 {
        format!("/proc/{pid}/fd/{dfd}")
    } else {
        return path;
    };
    match std::fs::read_link(link) {
        Ok(base) => join_resolved(&base, &path).unwrap_or(path),
        Err(_) => path,
    }
}

/// Peels the first non-empty, non-`.` `/`-delimited segment from `s`, returning
/// `(segment, remainder)`.
fn next_segment(mut s: &str) -> Option<(&str, &str)> {
    loop {
        s = s.trim_start_matches('/');
        if s.is_empty() {
            return None;
        }
        let (seg, rest) = match s.find('/') {
            Some(idx) => (&s[..idx], &s[idx..]),
            None => (s, ""),
        };
        if seg == "." {
            s = rest;
            continue;
        }
        return Some((seg, rest));
    }
}

fn is_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Parses an absolute path that continues below a `/proc/{self,thread-self}/...` (or the
/// process's own host pid) `cwd` or `fd/<n>` link, `/dev/fd/<n>`, or `/dev/std{in,out,err}`
/// link into `(proc_link_to_read, relative_remainder)`.
///
/// Other numeric pids (`/proc/1/cwd/...`) are deliberately left untouched because in a
/// container pid namespace a numeric pid does not name the same host process; downstream rules
/// still match those when the watched pattern appears in the trailing subpath. Bare links with
/// no trailing subpath (e.g. `/dev/fd/63`, `/proc/self/cwd`) return `None`.
fn proc_alias_link_and_rest(pid: u32, path: &str) -> Option<(String, &str)> {
    let (first, after_first) = next_segment(path)?;
    match first {
        "dev" => {
            let (second, after_second) = next_segment(after_first)?;
            let (fd_str, after_alias) = match second {
                "fd" => {
                    let (fd, rest) = next_segment(after_second)?;
                    if !is_ascii_digits(fd) {
                        return None;
                    }
                    (fd, rest)
                }
                "stdin" => ("0", after_second),
                "stdout" => ("1", after_second),
                "stderr" => ("2", after_second),
                _ => return None,
            };
            let rest = after_alias.trim_start_matches('/');
            if rest.is_empty() {
                return None;
            }
            Some((format!("/proc/{pid}/fd/{fd_str}"), rest))
        }
        "proc" => {
            let (pid_tok, after_pid) = next_segment(after_first)?;
            let pid_str = pid.to_string();
            if pid_tok != "self" && pid_tok != "thread-self" && pid_tok != pid_str {
                return None;
            }
            let (third, after_third) = next_segment(after_pid)?;
            let (base_prefix, kind, after_kind) = if third == "task" {
                let (tid, after_tid) = next_segment(after_third)?;
                if !is_ascii_digits(tid) {
                    return None;
                }
                let (k, after_k) = next_segment(after_tid)?;
                (format!("/proc/{pid_str}/task/{tid}"), k, after_k)
            } else {
                (format!("/proc/{pid_str}"), third, after_third)
            };
            let (link, after_alias) = match kind {
                "cwd" => (format!("{base_prefix}/cwd"), after_kind),
                "fd" => {
                    let (fd, after_fd) = next_segment(after_kind)?;
                    if !is_ascii_digits(fd) {
                        return None;
                    }
                    (format!("{base_prefix}/fd/{fd}"), after_fd)
                }
                _ => return None,
            };
            let rest = after_alias.trim_start_matches('/');
            if rest.is_empty() {
                return None;
            }
            Some((link, rest))
        }
        _ => None,
    }
}

/// Resolves a path continuing below a procfs `cwd` or descriptor link (`/proc/self/cwd/job`,
/// `/dev/fd/3/cron.d/x`, …) by reading the link target from `/proc` and joining the remainder.
///
/// - Checks `metadata(&link).is_dir()` on the `/proc` link itself (not on the target string in
///   the host mount namespace) so container mount namespaces work while regular-file fds are
///   never rewritten into a bogus `/path/to/file/subpath`.
/// - Only skips resolution at `MAX_PATH_LEN - 1` (255 bytes) when the path carries repetitive
///   padding (`/./`, `//`, `/..`, `/proc/`), so padded-truncation evasion (`/dev/fd/3/././...`,
///   `/proc/self/cwd/././...`) is not shortened below 255 bytes, while a legitimate long
///   filename (`/dev/fd/3/<245×a>`, `/proc/self/cwd/<240×a>`) still resolves to its real
///   directory (e.g. `/etc/cron.d/<240×a>`).
fn resolve_proc_alias_path(pid: u32, path: &str) -> Option<String> {
    if path.len() >= wire::MAX_PATH_LEN - 1
        && path.matches("/./").count()
            + path.matches("//").count()
            + path.matches("/..").count()
            + path.matches("/proc/").count()
            >= 8
    {
        return None;
    }
    let (link, rest) = proc_alias_link_and_rest(pid, path)?;
    if !std::fs::metadata(&link).is_ok_and(|m| m.is_dir()) {
        return None;
    }
    let base = std::fs::read_link(&link).ok()?;
    join_resolved(&base, rest)
}

/// `base` joined with the relative `path`, or `None` when `base` is not a usable
/// directory: not absolute (a pipe or socket fd reads as `pipe:[123]`), or a directory
/// that has since been deleted (the kernel appends ` (deleted)`).
pub(super) fn join_resolved(base: &std::path::Path, path: &str) -> Option<String> {
    let base = base.to_str()?;
    if !base.starts_with('/') || base.ends_with(" (deleted)") {
        return None;
    }
    Some(if base.ends_with('/') {
        format!("{base}{path}")
    } else {
        format!("{base}/{path}")
    })
}

/// Maps a `wire::FileChmodEvent` to `Event::FileChmod`. The path is the raw NUL-terminated argument, not resolved. `mode` is passed through unmasked.
/// `boot_epoch_offset_ns` and `container` as in [`file_open`].
#[must_use]
pub fn file_chmod(
    event: &wire::FileChmodEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let raw = &event.path[..(event.path_len as usize).min(wire::MAX_PATH_LEN)];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Event::FileChmod(FileChmodEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        path: String::from_utf8_lossy(&raw[..end]).into_owned(),
        mode: event.mode,
    })
}

/// 100 ns intervals between 1601-01-01 (the `FILETIME` epoch) and 1970-01-01.
pub(super) const FILETIME_UNIX_EPOCH: i64 = 116_444_736_000_000_000;

/// A requested Unix time as the raw `FILETIME` units `schema::FileSetTimeEvent` carries, so
/// one rule serves both OSes (#1036). Saturates instead of wrapping, and never returns the
/// 0/-1/-2 values the rule reads as "unchanged": a time before 1601 becomes 1, one past the
/// `i64` range `i64::MAX`.
pub(super) fn unix_to_filetime(sec: i64, nsec: i64) -> i64 {
    sec.saturating_mul(10_000_000)
        .saturating_add(nsec.clamp(0, 999_999_999) / 100)
        .saturating_add(FILETIME_UNIX_EPOCH)
        .max(1)
}

/// Joins the dentry names the probe copied (file first, root last) into a path. An incomplete
/// chain gets a `/...` prefix rather than passing for an absolute path.
pub(super) fn set_time_path(event: &wire::FileSetTimeEvent) -> String {
    let depth = usize::from(event.depth).min(wire::SET_TIME_COMPONENTS);
    let mut path = String::new();
    if event.flags & wire::SET_TIME_TRUNCATED != 0 {
        path.push_str("/...");
    }
    for slot in event.components[..depth].iter().rev() {
        let end = slot.iter().position(|&b| b == 0).unwrap_or(slot.len());
        if end == 0 {
            continue;
        }
        path.push('/');
        path.push_str(&String::from_utf8_lossy(&slot[..end]));
    }
    if path.is_empty() { "/".into() } else { path }
}

/// `inode_setattr` explicit timestamp request → the platform-neutral `FileSetTimeEvent`
/// (#1036). Only the fields the caller chose (`flags`) are `Some`.
#[must_use]
pub fn file_set_time(
    event: &wire::FileSetTimeEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    Event::FileSetTime(schema::FileSetTimeEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        path: set_time_path(event),
        creation_time: None,
        last_access_time: (event.flags & wire::SET_TIME_ATIME != 0)
            .then(|| unix_to_filetime(event.atime_sec, event.atime_nsec)),
        last_write_time: (event.flags & wire::SET_TIME_MTIME != 0)
            .then(|| unix_to_filetime(event.mtime_sec, event.mtime_nsec)),
        change_time: None,
    })
}

/// Maps a `wire::FileChownEvent` to `Event::FileChown`. The path is the raw NUL-terminated argument, not resolved. `uid`/`gid` of `u32::MAX` mean "unchanged" and are passed through.
/// `boot_epoch_offset_ns` and `container` as in [`file_open`].
#[must_use]
pub fn file_chown(
    event: &wire::FileChownEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let raw = &event.path[..(event.path_len as usize).min(wire::MAX_PATH_LEN)];
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    Event::FileChown(FileChownEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        path: String::from_utf8_lossy(&raw[..end]).into_owned(),
        uid: event.uid,
        gid: event.gid,
    })
}

/// Maps a `wire::FileSetxattrEvent` to `Event::FileSetxattr`: the target path and the attribute name,
/// both truncated to their buffer sizes. `boot_epoch_offset_ns` and `container` as in [`file_open`].
#[must_use]
pub fn file_setxattr(
    event: &wire::FileSetxattrEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let path_raw = &event.path[..(event.path_len as usize).min(wire::MAX_PATH_LEN)];
    let path_end = path_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(path_raw.len());
    let name_raw = &event.name[..(event.name_len as usize).min(wire::MAX_XATTR_NAME_LEN)];
    let name_end = name_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_raw.len());
    Event::FileSetxattr(FileSetxattrEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        path: String::from_utf8_lossy(&path_raw[..path_end]).into_owned(),
        name: String::from_utf8_lossy(&name_raw[..name_end]).into_owned(),
    })
}

/// Maps a `wire::FileRemovexattrEvent` to `Event::FileRemovexattr`: the target path and the attribute name,
/// both truncated to their buffer sizes. `boot_epoch_offset_ns` and `container` as in [`file_open`].
#[must_use]
pub fn file_removexattr(
    event: &wire::FileRemovexattrEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let path_raw = &event.path[..(event.path_len as usize).min(wire::MAX_PATH_LEN)];
    let path_end = path_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(path_raw.len());
    let name_raw = &event.name[..(event.name_len as usize).min(wire::MAX_XATTR_NAME_LEN)];
    let name_end = name_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(name_raw.len());
    Event::FileRemovexattr(FileRemovexattrEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        path: String::from_utf8_lossy(&path_raw[..path_end]).into_owned(),
        name: String::from_utf8_lossy(&name_raw[..name_end]).into_owned(),
    })
}

/// Maps a `wire::MountEvent` to `Event::Mount`. `source` and `fs_type` are `None` when the probe captured none
/// (length 0). `boot_epoch_offset_ns` and `container` as in [`file_open`].
#[must_use]
pub fn mount(
    event: &wire::MountEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let mp_raw = &event.mount_point[..(event.mount_point_len as usize).min(wire::MAX_PATH_LEN)];
    let mp_end = mp_raw.iter().position(|&b| b == 0).unwrap_or(mp_raw.len());
    let source = (event.source_len > 0).then(|| {
        let raw = &event.source[..(event.source_len as usize).min(wire::MAX_PATH_LEN)];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    });
    let fs_type = (event.fs_type_len > 0).then(|| {
        let raw = &event.fs_type[..(event.fs_type_len as usize).min(wire::MAX_FS_TYPE_LEN)];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        String::from_utf8_lossy(&raw[..end]).into_owned()
    });
    Event::Mount(MountEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        mount_point: String::from_utf8_lossy(&mp_raw[..mp_end]).into_owned(),
        source,
        fs_type,
        readonly: event.readonly,
        mounted: event.mounted,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::test_support::wire_meta;

    #[test]
    fn file_open_trims_nul_padding() {
        let mut path = [0u8; wire::MAX_PATH_LEN];
        let raw = b"/etc/cron.d/job\0";
        path[..raw.len()].copy_from_slice(raw);
        let event = wire::FileOpenEvent {
            meta: wire_meta(b"touch"),
            path,
            path_len: raw.len() as u16,
            flags: 0o101,
            dfd: AT_FDCWD,
            cwd: 0,
        };
        let Event::FileOpen(e) = file_open(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.path, "/etc/cron.d/job");
        assert_eq!(e.flags, 0o101);
        assert_eq!(e.meta.comm, "touch");
    }

    /// #1129: `openat(.., 0x4000_0000 | O_RDONLY)` succeeds and the probe records the bit, so
    /// an unprivileged process raised T1543.002 with a path of its choosing. The synthetic bits
    /// are cleared; every real `open(2)` flag, `O_TMPFILE` included, is kept.
    #[test]
    fn an_open_cannot_carry_a_synthetic_flag() {
        let open = |flags: u32| {
            let mut path = [0u8; wire::MAX_PATH_LEN];
            path[..11].copy_from_slice(b"/etc/passwd");
            let event = wire::FileOpenEvent {
                meta: wire_meta(b"forge"),
                path,
                path_len: 11,
                flags,
                dfd: AT_FDCWD,
                cwd: 0,
            };
            let Event::FileOpen(e) = file_open(&event, 0, None) else {
                panic!("wrong variant")
            };
            e.flags
        };
        for synthetic in [
            schema::FLAG_PERSISTENCE_ARTIFACT,
            schema::FLAG_PERSISTENCE_TASK_ARTIFACT,
            schema::FLAG_PERSISTENCE_TASK_ACTION_UNKNOWN,
            schema::FLAG_PERSISTENCE_ACCOUNT_ARTIFACT,
            schema::FLAG_PERSISTENCE_SYSTEMD_ARTIFACT,
            schema::FLAG_PERSISTENCE_BTM_ARTIFACT,
            schema::FLAG_APPLICATION_BLOCKED,
            schema::FLAG_PERSISTENCE_TASK_UPDATE_ARTIFACT,
        ] {
            assert_eq!(open(synthetic | 0o2), 0o2, "{synthetic:#010x}");
        }
        assert_eq!(open(u32::MAX), OPEN_FLAGS_MASK);
        // O_TMPFILE | O_RDWR (with O_DIRECTORY) and O_PATH | O_CLOEXEC stay whole.
        assert_eq!(open(0x0041_0002), 0x0041_0002);
        assert_eq!(open(0x0020_0000 | 0o2_000_000), 0x0020_0000 | 0o2_000_000);
    }

    /// #349: an `openat2` whose `open_how` could not be read is still reported, with the probe's
    /// `FILE_OPEN_FLAGS_UNREAD` marker. The marker is outside the open-flag mask, so userspace
    /// reports `flags = 0` (unknown) and the event survives — never dropped.
    #[test]
    fn an_openat2_with_unread_flags_is_reported_with_zero_flags() {
        let mut path = [0u8; wire::MAX_PATH_LEN];
        path[..11].copy_from_slice(b"/etc/shadow");
        let event = wire::FileOpenEvent {
            meta: wire_meta(b"reader"),
            path,
            path_len: 11,
            flags: wire::FILE_OPEN_FLAGS_UNREAD,
            dfd: AT_FDCWD,
            cwd: 0,
        };
        let Event::FileOpen(e) = file_open(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.path, "/etc/shadow");
        assert_eq!(e.flags, 0);
    }

    #[test]
    fn hostile_comm_is_lossy_not_fatal() {
        let event = wire::FileOpenEvent {
            meta: wire_meta(&[0xff, 0xfe, b'x']),
            path: [0; wire::MAX_PATH_LEN],
            path_len: 0,
            flags: 0,
            dfd: AT_FDCWD,
            cwd: 0,
        };
        let Event::FileOpen(e) = file_open(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert!(e.meta.comm.contains('\u{fffd}'), "{:?}", e.meta.comm);
    }

    #[test]
    fn file_write_carries_fd_and_requested_bytes_not_a_path() {
        let event = wire::FileWriteEvent {
            meta: wire_meta(b"tar"),
            fd: 4,
            bytes_requested: 65_536,
        };
        let Event::FileWrite(e) = file_write(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.fd, 4);
        assert_eq!(e.bytes_requested, 65_536);
        assert_eq!(e.meta.comm, "tar");
    }

    /// A vectored write sums lengths that can pass 4 GiB: the event keeps the 64-bit total, so
    /// the ransomware write-volume signal is not capped by the width of one `count`.
    #[test]
    fn file_write_keeps_a_vectored_sum_past_the_u32_range() {
        let event = wire::FileWriteEvent {
            meta: wire_meta(b"enc"),
            fd: 9,
            bytes_requested: 3 * (u64::from(u32::MAX) + 1),
        };
        let Event::FileWrite(e) = file_write(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.bytes_requested, 3 * (u64::from(u32::MAX) + 1));
    }

    #[test]
    fn file_delete_trims_nul_padding() {
        let mut path = [0u8; wire::MAX_PATH_LEN];
        let raw = b"/var/log/auth.log\0";
        path[..raw.len()].copy_from_slice(raw);
        let event = wire::FileDeleteEvent {
            meta: wire_meta(b"rm"),
            path,
            path_len: raw.len() as u16,
        };
        let Event::FileDelete(e) = file_delete(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.path, "/var/log/auth.log");
    }

    #[test]
    fn file_rename_keeps_old_and_new_path_distinct() {
        let mut old_path = [0u8; wire::MAX_PATH_LEN];
        let old_raw = b"/home/user/invoice.pdf\0";
        old_path[..old_raw.len()].copy_from_slice(old_raw);
        let mut new_path = [0u8; wire::MAX_PATH_LEN];
        let new_raw = b"/home/user/invoice.pdf.locked\0";
        new_path[..new_raw.len()].copy_from_slice(new_raw);
        let event = wire::FileRenameEvent {
            meta: wire_meta(b"encryptor"),
            old_path,
            old_path_len: old_raw.len() as u16,
            new_path,
            new_path_len: new_raw.len() as u16,
            flags: 0,
            old_dfd: AT_FDCWD,
            new_dfd: AT_FDCWD,
        };
        let Event::FileRename(e) = file_rename(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.old_path, "/home/user/invoice.pdf");
        assert_eq!(e.new_path, "/home/user/invoice.pdf.locked");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn file_rename_carries_the_renaming_processes_executable_path() {
        let mut old_path = [0u8; wire::MAX_PATH_LEN];
        let old_raw = b"/home/user/invoice.pdf\0";
        old_path[..old_raw.len()].copy_from_slice(old_raw);
        let mut new_path = [0u8; wire::MAX_PATH_LEN];
        let new_raw = b"/home/user/invoice.pdf.locked\0";
        new_path[..new_raw.len()].copy_from_slice(new_raw);
        let mut meta = wire_meta(b"encryptor");
        meta.pid = std::process::id();
        let event = wire::FileRenameEvent {
            meta,
            old_path,
            old_path_len: old_raw.len() as u16,
            new_path,
            new_path_len: new_raw.len() as u16,
            flags: 0,
            old_dfd: AT_FDCWD,
            new_dfd: AT_FDCWD,
        };
        let Event::FileRename(e) = file_rename(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert!(
            e.executable_path.is_some_and(|p| p.starts_with('/')),
            "expected the test binary's own exe path"
        );
    }

    fn set_time_event(names: &[&str], flags: u16) -> wire::FileSetTimeEvent {
        let mut components = [[0u8; wire::SET_TIME_COMPONENT_LEN]; wire::SET_TIME_COMPONENTS];
        for (slot, name) in components.iter_mut().zip(names) {
            slot[..name.len()].copy_from_slice(name.as_bytes());
        }
        wire::FileSetTimeEvent {
            meta: wire_meta(b"touch"),
            components,
            depth: names.len() as u8,
            reserved0: 0,
            flags,
            reserved1: 0,
            atime_sec: 123, // set only when the flag says so
            atime_nsec: 0,
            mtime_sec: 1_262_304_000, // 2010-01-01T00:00:00Z
            mtime_nsec: 500,
        }
    }

    #[test]
    fn file_set_time_reports_only_the_times_the_caller_chose_in_filetime_units() {
        let event = set_time_event(&["a.sh", "tmp"], wire::SET_TIME_MTIME);
        let Event::FileSetTime(e) = file_set_time(&event, 0, None) else {
            panic!("expected FileSetTime")
        };
        assert_eq!(e.path, "/tmp/a.sh");
        assert_eq!(e.last_access_time, None);
        assert_eq!(e.creation_time, None);
        assert_eq!(e.change_time, None);
        // 2010-01-01 is 129_067_776_000_000_000 in FILETIME; 500 ns is five 100 ns ticks.
        assert_eq!(e.last_write_time, Some(129_067_776_000_000_005));
    }

    #[test]
    fn file_set_time_path_is_joined_root_first_and_marks_an_incomplete_chain() {
        let whole = set_time_event(&["auth.log", "log", "var"], wire::SET_TIME_MTIME);
        assert_eq!(set_time_path(&whole), "/var/log/auth.log");
        let cut = set_time_event(
            &["auth.log", "log"],
            wire::SET_TIME_MTIME | wire::SET_TIME_TRUNCATED,
        );
        assert_eq!(set_time_path(&cut), "/.../log/auth.log");
        // A file at the root, an empty slot and a depth past the array are all handled.
        assert_eq!(set_time_path(&set_time_event(&["x"], 0)), "/x");
        assert_eq!(set_time_path(&set_time_event(&[], 0)), "/");
        let mut deep = set_time_event(&["a"], 0);
        deep.depth = 200;
        // The "/..." marker comes from the probe's truncation flag only, not from the depth.
        assert_eq!(set_time_path(&deep), "/a");
    }

    #[test]
    fn file_set_time_never_produces_an_unchanged_sentinel_or_wraps() {
        assert_eq!(unix_to_filetime(i64::MIN, 0), 1, "before 1601");
        assert_eq!(unix_to_filetime(i64::MAX, 0), i64::MAX, "past the range");
        assert_eq!(unix_to_filetime(0, -5), FILETIME_UNIX_EPOCH, "bad nsec");
        for t in [
            unix_to_filetime(-11_644_473_600, 0),
            unix_to_filetime(-20_000_000_000, 0),
        ] {
            assert!(t > 0, "{t}");
        }
    }

    #[test]
    fn file_chmod_carries_mode_and_trims_nul_padding() {
        let mut path = [0u8; wire::MAX_PATH_LEN];
        let raw = b"/tmp/backdoor\0";
        path[..raw.len()].copy_from_slice(raw);
        let event = wire::FileChmodEvent {
            meta: wire_meta(b"chmod"),
            path,
            path_len: raw.len() as u16,
            mode: 0o4755,
        };
        let Event::FileChmod(e) = file_chmod(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.path, "/tmp/backdoor");
        assert_eq!(e.mode, 0o4755);
    }

    #[test]
    fn file_chown_carries_uid_and_gid_distinctly() {
        let mut path = [0u8; wire::MAX_PATH_LEN];
        let raw = b"/tmp/backdoor\0";
        path[..raw.len()].copy_from_slice(raw);
        let event = wire::FileChownEvent {
            meta: wire_meta(b"chown"),
            path,
            path_len: raw.len() as u16,
            uid: 0,
            gid: 1000,
        };
        let Event::FileChown(e) = file_chown(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.path, "/tmp/backdoor");
        assert_eq!(e.uid, 0);
        assert_eq!(e.gid, 1000);
    }

    #[test]
    fn file_setxattr_carries_path_and_name_distinctly() {
        let mut path = [0u8; wire::MAX_PATH_LEN];
        let raw_path = b"/tmp/backdoor\0";
        path[..raw_path.len()].copy_from_slice(raw_path);
        let mut name = [0u8; wire::MAX_XATTR_NAME_LEN];
        let raw_name = b"security.capability\0";
        name[..raw_name.len()].copy_from_slice(raw_name);
        let event = wire::FileSetxattrEvent {
            meta: wire_meta(b"setcap"),
            path,
            path_len: raw_path.len() as u16,
            name,
            name_len: raw_name.len() as u16,
        };
        let Event::FileSetxattr(e) = file_setxattr(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.path, "/tmp/backdoor");
        assert_eq!(e.name, "security.capability");
    }

    #[test]
    fn file_removexattr_carries_path_and_name_distinctly() {
        let mut path = [0u8; wire::MAX_PATH_LEN];
        let raw_path = b"/tmp/backdoor\0";
        path[..raw_path.len()].copy_from_slice(raw_path);
        let mut name = [0u8; wire::MAX_XATTR_NAME_LEN];
        let raw_name = b"security.selinux\0";
        name[..raw_name.len()].copy_from_slice(raw_name);
        let event = wire::FileRemovexattrEvent {
            meta: wire_meta(b"evade"),
            path,
            path_len: raw_path.len() as u16,
            name,
            name_len: raw_name.len() as u16,
        };
        let Event::FileRemovexattr(e) = file_removexattr(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.path, "/tmp/backdoor");
        assert_eq!(e.name, "security.selinux");
    }

    fn packed_str<const N: usize>(s: &[u8]) -> ([u8; N], u16) {
        let mut buf = [0u8; N];
        buf[..s.len()].copy_from_slice(s);
        (buf, s.len() as u16)
    }

    #[test]
    fn mount_carries_source_and_fs_type() {
        let (mount_point, mount_point_len) = packed_str::<{ wire::MAX_PATH_LEN }>(b"/mnt/x");
        let (source, source_len) = packed_str::<{ wire::MAX_PATH_LEN }>(b"/");
        let (fs_type, fs_type_len) = packed_str::<{ wire::MAX_FS_TYPE_LEN }>(b"ext4");
        let event = wire::MountEvent {
            meta: wire_meta(b"mount"),
            mount_point,
            mount_point_len,
            source,
            source_len,
            fs_type,
            fs_type_len: fs_type_len as u8,
            readonly: false,
            mounted: true,
        };
        let Event::Mount(e) = mount(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.mount_point, "/mnt/x");
        assert_eq!(e.source.as_deref(), Some("/"));
        assert_eq!(e.fs_type.as_deref(), Some("ext4"));
        assert!(e.mounted);
        assert!(!e.readonly);
    }

    #[test]
    fn mount_readonly_bind_remount_is_flagged() {
        let (mount_point, mount_point_len) = packed_str::<{ wire::MAX_PATH_LEN }>(b"/");
        let event = wire::MountEvent {
            meta: wire_meta(b"mount"),
            mount_point,
            mount_point_len,
            source: [0; wire::MAX_PATH_LEN],
            source_len: 0,
            fs_type: [0; wire::MAX_FS_TYPE_LEN],
            fs_type_len: 0,
            readonly: true,
            mounted: true,
        };
        let Event::Mount(e) = mount(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert!(e.readonly);
        assert_eq!(e.source, None, "no source arg on this call shape");
        assert_eq!(e.fs_type, None);
    }

    #[test]
    fn unmount_has_no_source_or_fs_type() {
        let (mount_point, mount_point_len) = packed_str::<{ wire::MAX_PATH_LEN }>(b"/mnt/x");
        let event = wire::MountEvent {
            meta: wire_meta(b"umount"),
            mount_point,
            mount_point_len,
            source: [0; wire::MAX_PATH_LEN],
            source_len: 0,
            fs_type: [0; wire::MAX_FS_TYPE_LEN],
            fs_type_len: 0,
            readonly: false,
            mounted: false,
        };
        let Event::Mount(e) = mount(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert!(!e.mounted);
        assert_eq!(e.source, None);
        assert_eq!(e.fs_type, None);
    }

    fn rename_with(
        pid: u32,
        old: &[u8],
        old_dfd: i32,
        new: &[u8],
        new_dfd: i32,
    ) -> FileRenameEvent {
        let mut old_path = [0u8; wire::MAX_PATH_LEN];
        old_path[..old.len()].copy_from_slice(old);
        let mut new_path = [0u8; wire::MAX_PATH_LEN];
        new_path[..new.len()].copy_from_slice(new);
        let mut meta = wire_meta(b"mv");
        meta.pid = pid;
        let event = wire::FileRenameEvent {
            meta,
            old_path,
            old_path_len: old.len() as u16,
            new_path,
            new_path_len: new.len() as u16,
            flags: 0,
            old_dfd,
            new_dfd,
        };
        let Event::FileRename(e) = file_rename(&event, 0, None) else {
            panic!("wrong variant")
        };
        e
    }

    fn rename_flags_event(flags: u16) -> wire::FileRenameEvent {
        let mut old_path = [0u8; wire::MAX_PATH_LEN];
        old_path[..7].copy_from_slice(b"/tmp/a\0");
        let mut new_path = [0u8; wire::MAX_PATH_LEN];
        new_path[..18].copy_from_slice(b"/etc/cron.d/clean\0");
        wire::FileRenameEvent {
            meta: wire_meta(b"mv"),
            old_path,
            old_path_len: 7,
            new_path,
            new_path_len: 18,
            flags,
            old_dfd: AT_FDCWD,
            new_dfd: AT_FDCWD,
        }
    }

    #[test]
    fn a_renameat2_exchange_reaches_the_schema_event_as_an_exchange() {
        let flags = wire::renameat2_event_flags(u64::from(wire::RENAME_EXCHANGE));
        let Event::FileRename(e) = file_rename(&rename_flags_event(flags), 0, None) else {
            panic!("wrong variant")
        };
        assert!(e.exchange);
        assert_eq!(
            (e.old_path.as_str(), e.new_path.as_str()),
            ("/tmp/a", "/etc/cron.d/clean")
        );
    }

    #[test]
    fn a_plain_rename_or_a_noreplace_rename_is_not_an_exchange() {
        for flags in [
            0,
            wire::RENAME_NOREPLACE as u16,
            wire::RENAME_WHITEOUT as u16,
        ] {
            let Event::FileRename(e) = file_rename(&rename_flags_event(flags), 0, None) else {
                panic!("wrong variant")
            };
            assert!(!e.exchange, "flags {flags:#x} is not an exchange");
        }
    }

    #[test]
    fn an_absolute_rename_path_is_never_touched() {
        let e = rename_with(u32::MAX, b"/tmp/a\0", AT_FDCWD, b"/tmp/b\0", 3);
        assert_eq!(
            (e.old_path.as_str(), e.new_path.as_str()),
            ("/tmp/a", "/tmp/b")
        );
    }

    #[test]
    fn a_relative_path_whose_process_is_gone_stays_as_the_sensor_reported_it() {
        // No such pid: nothing to resolve against, so no guess.
        let e = rename_with(u32::MAX, b"f1\0", AT_FDCWD, b"f1.bak\0", AT_FDCWD);
        assert_eq!((e.old_path.as_str(), e.new_path.as_str()), ("f1", "f1.bak"));
    }

    #[test]
    fn a_negative_dirfd_other_than_the_cwd_is_not_resolved() {
        assert_eq!(resolve_dirfd_path(std::process::id(), -1, b"x"), "x");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_relative_path_is_resolved_against_the_processs_cwd_for_at_fdcwd() {
        let cwd = std::env::current_dir().unwrap();
        let resolved = resolve_dirfd_path(std::process::id(), AT_FDCWD, b"f1.bak");
        assert_eq!(resolved, format!("{}/f1.bak", cwd.display()));
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_relative_path_is_resolved_against_a_real_directory_fd() {
        use std::os::fd::AsRawFd as _;
        let dir = std::env::temp_dir().join(format!("normalize-dfd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let handle = std::fs::File::open(&dir).unwrap();
        let canonical = std::fs::canonicalize(&dir).unwrap();

        let resolved = resolve_dirfd_path(std::process::id(), handle.as_raw_fd(), b"usr/bin/x");

        assert_eq!(resolved, format!("{}/usr/bin/x", canonical.display()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// An open event for `path` made by `pid`, relative to `dfd`.
    fn open_of(pid: u32, dfd: i32, path: &[u8]) -> String {
        let mut raw = [0u8; wire::MAX_PATH_LEN];
        raw[..path.len()].copy_from_slice(path);
        let mut meta = wire_meta(b"sh");
        meta.pid = pid;
        let event = wire::FileOpenEvent {
            meta,
            path: raw,
            path_len: path.len() as u16,
            flags: 0o101,
            dfd,
            cwd: 0,
        };
        let Event::FileOpen(e) = file_open(&event, 0, None) else {
            panic!("wrong variant")
        };
        e.path
    }

    /// An open of `path` against `AT_FDCWD` as the v31 probe reports it: the working directory in
    /// the second half of the path buffer, `names` leaf first, with the given `cwd` word. `pid` is
    /// one no process has, so a path that came out right did not come from `/proc`.
    fn open_with_probe_cwd(path: &[u8], names: &[&[u8]], cwd: u32) -> String {
        let mut raw = [0u8; wire::MAX_PATH_LEN];
        raw[..path.len()].copy_from_slice(path);
        for (slot, name) in names.iter().enumerate() {
            let start = wire::OPEN_CWD_OFFSET + slot * wire::OPEN_CWD_SLOT_LEN;
            raw[start..start + name.len()].copy_from_slice(name);
        }
        let mut meta = wire_meta(b"bash");
        meta.pid = u32::MAX;
        let event = wire::FileOpenEvent {
            meta,
            path: raw,
            path_len: path.len() as u16,
            flags: 0o101,
            dfd: AT_FDCWD,
            cwd,
        };
        let Event::FileOpen(e) = file_open(&event, 0, None) else {
            panic!("wrong variant")
        };
        e.path
    }

    fn complete(depth: usize) -> u32 {
        wire::OPEN_CWD_COMPLETE | depth as u32
    }

    /// The race behind agent#443's `cron-relative-cd`: the shell wrote `x` in `/etc/cron.d` and
    /// then ran `cd /`. The probe read the directory at the open; `/proc` would say `/`.
    #[test]
    fn a_relative_open_uses_the_working_directory_the_probe_stored() {
        let path = open_with_probe_cwd(b"job.marker", &[b"cron.d", b"etc"], complete(2));
        assert_eq!(path, "/etc/cron.d/job.marker");
    }

    #[test]
    fn a_relative_open_from_the_root_directory_gets_one_slash() {
        assert_eq!(open_with_probe_cwd(b"x", &[], complete(0)), "/x");
    }

    #[test]
    fn a_relative_path_with_subdirectories_keeps_them_after_the_stored_directory() {
        let path = open_with_probe_cwd(b"sub/x", &[b"cron.d", b"etc"], complete(2));
        assert_eq!(path, "/etc/cron.d/sub/x");
    }

    /// Six slots is all the probe stores; the walk that ran out of them reports no `COMPLETE`.
    #[test]
    fn every_slot_in_use_still_makes_a_path() {
        let names: [&[u8]; 6] = [b"f", b"e", b"d", b"c", b"b", b"a"];
        assert_eq!(
            open_with_probe_cwd(b"x", &names, complete(6)),
            "/a/b/c/d/e/f/x"
        );
    }

    /// Without `COMPLETE` the slots are not the whole directory (a mount below the root mount, a
    /// name cut short, more directories than slots): the probe's names are ignored and the old
    /// rule applies, which keeps a path it cannot read from `/proc` raw.
    #[test]
    fn an_incomplete_walk_leaves_the_raw_path() {
        assert_eq!(open_with_probe_cwd(b"x", &[b"cron.d", b"etc"], 2), "x");
        assert_eq!(open_with_probe_cwd(b"x", &[b"cron.d", b"etc"], 0), "x");
    }

    #[test]
    fn a_stored_directory_with_an_empty_name_is_not_used() {
        assert_eq!(open_with_probe_cwd(b"x", &[b"", b"etc"], complete(2)), "x");
        assert_eq!(open_with_probe_cwd(b"x", &[b"a"], complete(7)), "x");
    }

    #[test]
    fn an_absolute_path_ignores_the_stored_directory() {
        let path = open_with_probe_cwd(b"/etc/passwd", &[b"cron.d", b"etc"], complete(2));
        assert_eq!(path, "/etc/passwd");
    }

    /// A directory fd names another directory than the working directory: nothing stored applies.
    #[test]
    fn a_directory_fd_open_ignores_the_stored_directory() {
        let mut raw = [0u8; wire::MAX_PATH_LEN];
        raw[..1].copy_from_slice(b"x");
        raw[wire::OPEN_CWD_OFFSET..wire::OPEN_CWD_OFFSET + 3].copy_from_slice(b"etc");
        let mut meta = wire_meta(b"bash");
        meta.pid = u32::MAX;
        let event = wire::FileOpenEvent {
            meta,
            path: raw,
            path_len: 1,
            flags: 0o101,
            dfd: 5,
            cwd: complete(1),
        };
        let Event::FileOpen(e) = file_open(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.path, "x");
    }

    /// A write to `cron.d/x` after `cd /etc/cron.d` reached the rules as the bare `x`, which no
    /// path-prefix rule matches.
    #[test]
    #[cfg(target_os = "linux")]
    fn a_relative_open_is_made_absolute_against_the_working_directory() {
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            open_of(std::process::id(), AT_FDCWD, b"cronhyp.marker"),
            format!("{}/cronhyp.marker", cwd.display())
        );
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_relative_open_is_made_absolute_against_a_real_directory_fd() {
        use std::os::fd::AsRawFd as _;
        let dir = std::env::temp_dir().join(format!("open-dfd-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let handle = std::fs::File::open(&dir).unwrap();
        let canonical = std::fs::canonicalize(&dir).unwrap();
        assert_eq!(
            open_of(std::process::id(), handle.as_raw_fd(), b"job"),
            format!("{}/job", canonical.display())
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_absolute_open_is_left_as_it_is() {
        assert_eq!(
            open_of(std::process::id(), AT_FDCWD, b"/etc/cron.d/job"),
            "/etc/cron.d/job"
        );
        // The kernel ignores the fd for an absolute path, so a made-up one changes nothing.
        assert_eq!(
            open_of(std::process::id(), 3, b"/etc/crontab"),
            "/etc/crontab"
        );
    }

    /// A short-lived `sh` has exited by the time the event is normalized: the raw path is kept,
    /// never a guessed directory.
    #[test]
    fn a_relative_open_of_a_process_that_is_gone_keeps_the_raw_path() {
        assert_eq!(
            open_of(u32::MAX, AT_FDCWD, b"cronhyp.marker"),
            "cronhyp.marker"
        );
    }

    #[test]
    fn a_relative_open_with_a_negative_dirfd_other_than_the_cwd_keeps_the_raw_path() {
        assert_eq!(open_of(std::process::id(), -1, b"x"), "x");
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn a_dirfd_that_is_not_a_directory_is_not_resolved() {
        use std::os::fd::AsRawFd as _;
        let (reader, _writer) = std::io::pipe().unwrap();
        // /proc/<pid>/fd/<n> reads as `pipe:[ino]`, which is no directory.
        assert_eq!(
            resolve_dirfd_path(std::process::id(), reader.as_raw_fd(), b"x"),
            "x"
        );
    }

    #[test]
    fn a_deleted_directory_is_not_a_base() {
        let base = std::path::Path::new("/tmp/gone (deleted)");
        assert_eq!(join_resolved(base, "f"), None);
        assert_eq!(join_resolved(std::path::Path::new("pipe:[1]"), "f"), None);
        assert_eq!(
            join_resolved(std::path::Path::new("/tmp/"), "f").as_deref(),
            Some("/tmp/f")
        );
    }

    #[test]
    fn proc_alias_link_and_rest_parses_cwd_and_fd_aliases_only_with_subpath() {
        assert_eq!(
            proc_alias_link_and_rest(4242, "/proc/self/cwd/job"),
            Some(("/proc/4242/cwd".to_string(), "job"))
        );
        assert_eq!(
            proc_alias_link_and_rest(4242, "/proc/thread-self/fd/3/cron.d/x"),
            Some(("/proc/4242/fd/3".to_string(), "cron.d/x"))
        );
        assert_eq!(
            proc_alias_link_and_rest(4242, "/./proc/self/./cwd/job"),
            Some(("/proc/4242/cwd".to_string(), "job"))
        );
        assert_eq!(
            proc_alias_link_and_rest(4242, "/proc/4242/cwd/etc/cron.d/x"),
            Some(("/proc/4242/cwd".to_string(), "etc/cron.d/x"))
        );
        // Another numeric pid is left raw (could be a container-namespace pid).
        assert_eq!(
            proc_alias_link_and_rest(4242, "/proc/1/cwd/etc/cron.d/x"),
            None
        );
        assert_eq!(
            proc_alias_link_and_rest(4242, "/proc/self/task/7/fd/4/job"),
            Some(("/proc/4242/task/7/fd/4".to_string(), "job"))
        );
        assert_eq!(
            proc_alias_link_and_rest(4242, "/dev/fd/3/cron.d/x"),
            Some(("/proc/4242/fd/3".to_string(), "cron.d/x"))
        );
        assert_eq!(
            proc_alias_link_and_rest(4242, "//dev//stdin/job"),
            Some(("/proc/4242/fd/0".to_string(), "job"))
        );
        // Bare links with no subpath and non-alias paths must not be rewritten.
        for bare in [
            "/proc/self/cwd",
            "/proc/self/fd/3",
            "/dev/fd/63",
            "/dev/stdin",
            "/dev/fd/abc/x",
            "/etc/cron.d/job",
        ] {
            assert_eq!(proc_alias_link_and_rest(4242, bare), None, "{bare}");
        }
    }

    #[test]
    #[cfg(target_os = "linux")]
    fn proc_cwd_and_dev_fd_aliases_are_resolved_for_open_and_rename() {
        use std::os::fd::AsRawFd as _;
        let pid = std::process::id();
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            open_of(pid, AT_FDCWD, b"/proc/self/cwd/job"),
            format!("{}/job", cwd.display())
        );

        let dir = std::env::temp_dir().join(format!("open-alias-fd-{pid}"));
        std::fs::create_dir_all(&dir).unwrap();
        let handle = std::fs::File::open(&dir).unwrap();
        let canonical = std::fs::canonicalize(&dir).unwrap();
        let dev_fd_path = format!("/dev/fd/{}/job", handle.as_raw_fd());
        assert_eq!(
            open_of(pid, AT_FDCWD, dev_fd_path.as_bytes()),
            format!("{}/job", canonical.display())
        );
        let proc_fd_path = format!("/proc/self/fd/{}/job", handle.as_raw_fd());
        assert_eq!(
            open_of(pid, AT_FDCWD, proc_fd_path.as_bytes()),
            format!("{}/job", canonical.display())
        );
        // A regular-file fd must NOT be rewritten into `/tmp/file/job`.
        let reg_file_path = dir.join("plain.txt");
        let reg_handle = std::fs::File::create(&reg_file_path).unwrap();
        let reg_fd_path = format!("/dev/fd/{}/job", reg_handle.as_raw_fd());
        assert_eq!(open_of(pid, AT_FDCWD, reg_fd_path.as_bytes()), reg_fd_path);
        // A buffer-filling 255-byte padded alias path must not be shortened below
        // MAX_PATH_LEN - 1, while a 255-byte unpadded long filename behind an alias MUST still
        // resolve so `/dev/fd/3/<245×a>` or `/proc/self/cwd/<240×a>` reaches its real dir.
        let padded_alias = format!("/proc/self/cwd/{}", "./".repeat(120));
        let truncated_alias = &padded_alias[..wire::MAX_PATH_LEN - 1];
        assert_eq!(
            open_of(pid, AT_FDCWD, truncated_alias.as_bytes()),
            truncated_alias
        );
        let long_name = "a".repeat(wire::MAX_PATH_LEN - 1 - "/proc/self/cwd/".len());
        let long_cwd_alias = format!("/proc/self/cwd/{long_name}");
        assert_eq!(long_cwd_alias.len(), wire::MAX_PATH_LEN - 1);
        assert_eq!(
            open_of(pid, AT_FDCWD, long_cwd_alias.as_bytes()),
            format!("{}/{long_name}", cwd.display())
        );
        // If the process is gone, the raw alias path is kept unchanged.
        assert_eq!(
            open_of(u32::MAX, AT_FDCWD, b"/proc/self/cwd/job"),
            "/proc/self/cwd/job"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }
    fn path_buf(path: &[u8]) -> ([u8; wire::MAX_PATH_LEN], u16) {
        let mut buf = [0u8; wire::MAX_PATH_LEN];
        buf[..path.len()].copy_from_slice(path);
        (buf, path.len() as u16)
    }

    fn link_event(
        kind: u8,
        target: &[u8],
        target_dfd: i32,
        link: &[u8],
        link_dfd: i32,
    ) -> wire::FileLinkEvent {
        let (target, target_len) = path_buf(target);
        let (link_path, link_path_len) = path_buf(link);
        wire::FileLinkEvent {
            meta: wire_meta(b"ln"),
            target,
            target_len,
            link_path,
            link_path_len,
            kind,
            reserved: [0; 3],
            flags: 0,
            target_dfd,
            link_dfd,
            reserved2: 0,
        }
    }

    fn normalized_link(event: &wire::FileLinkEvent) -> FileLinkEvent {
        let Event::FileLink(e) = file_link(event, 0, None) else {
            panic!("wrong variant")
        };
        e
    }

    #[test]
    fn a_symlink_keeps_its_target_exactly_as_written_and_names_the_link() {
        let e = normalized_link(&link_event(
            wire::LINK_KIND_SYMLINK,
            b"/etc/shadow",
            AT_FDCWD,
            b"/tmp/.x",
            AT_FDCWD,
        ));
        assert_eq!(e.kind, LinkKind::Symlink);
        assert_eq!(e.target, "/etc/shadow");
        assert_eq!(e.link_path, "/tmp/.x");
        assert_eq!(e.meta.comm, "ln");
    }

    #[test]
    fn a_relative_symlink_target_is_never_resolved_against_the_creators_directory() {
        // The kernel reads it from the link's own directory, so a guess from the creator's
        // `/proc/<pid>/cwd` would name a file the link never reaches.
        let own = std::process::id();
        let mut event = link_event(
            wire::LINK_KIND_SYMLINK,
            b"../shadow",
            AT_FDCWD,
            b"/tmp/x/link",
            AT_FDCWD,
        );
        event.meta.pid = own;
        let e = normalized_link(&event);
        assert_eq!(e.target, "../shadow");
        assert_eq!(e.resolved_target().as_deref(), Some("/tmp/x/../shadow"));
    }

    #[test]
    fn a_hard_link_reports_both_paths_and_its_kind() {
        let e = normalized_link(&link_event(
            wire::LINK_KIND_HARDLINK,
            b"/etc/shadow",
            AT_FDCWD,
            b"/var/tmp/s",
            AT_FDCWD,
        ));
        assert_eq!(e.kind, LinkKind::Hardlink);
        assert_eq!(e.target, "/etc/shadow");
        assert_eq!(e.link_path, "/var/tmp/s");
    }

    #[test]
    fn a_relative_link_path_whose_process_is_gone_stays_as_the_sensor_reported_it() {
        let mut event = link_event(
            wire::LINK_KIND_SYMLINK,
            b"/etc/shadow",
            AT_FDCWD,
            b"x",
            AT_FDCWD,
        );
        event.meta.pid = u32::MAX;
        assert_eq!(normalized_link(&event).link_path, "x");
    }

    #[test]
    fn a_link_with_an_unterminated_or_overlong_length_never_reads_past_the_buffer() {
        let mut event = link_event(
            wire::LINK_KIND_SYMLINK,
            &[b'a'; wire::MAX_PATH_LEN],
            AT_FDCWD,
            b"/tmp/l",
            AT_FDCWD,
        );
        event.target_len = u16::MAX;
        let e = normalized_link(&event);
        assert_eq!(e.target.len(), wire::MAX_PATH_LEN);
    }

    #[test]
    fn an_empty_hard_link_target_from_at_empty_path_stays_empty() {
        let e = normalized_link(&link_event(
            wire::LINK_KIND_HARDLINK,
            b"",
            3,
            b"/tmp/l",
            AT_FDCWD,
        ));
        assert_eq!(e.target, "");
        assert_eq!(e.resolved_target(), None);
    }
}
