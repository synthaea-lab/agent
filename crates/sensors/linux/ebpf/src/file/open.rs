//! File opens: the `openat`/`openat2`/`open` syscall handlers.

use aya_ebpf::{
    Global,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes, bpf_probe_read_user,
        bpf_probe_read_user_str_bytes,
    },
    macros::{map, raw_tracepoint},
    maps::{PerCpuArray, RingBuf},
    programs::{RawTracePointContext, TracePointContext},
};
use sensor_linux_wire::{
    FileOpenEvent, MAX_PATH_LEN, OPEN_CWD_COMPLETE, OPEN_CWD_OFFSET, OPEN_CWD_SLOT_LEN,
    OPEN_CWD_SLOTS, SINGLE_NAME_MAX, file_filter, is_filtered_path, is_single_name_read,
    openat2_event_flags,
};

use super::{FILE_FILTER_PROGS, stored_path_filtered};
use crate::{
    arch::{SyscallRecord, ULONG_SIZE, arg_offset, read_kernel_ulong},
    fill_event_meta, into_ret,
    mount_signal::signal::is_agent_own_pid,
};

/// Ring buffer shared with userspace for `open` events. One record is 344 bytes (a 336-byte
/// `FileOpenEvent` plus the ring's 8-byte header), so 256 KiB held about 760. systemd's device
/// enumeration reads `uevent` and friends under `/sys` with relative `openat`, which the read
/// filter cannot see (#334), in bursts of a few thousand opens. In the lab (2 vCPU, release
/// agent, 2026-11-24) 256 KiB lost 6,355 of 10,000 opens sent in bursts of 2,000 and 3,000;
/// 1 MiB lost none.
#[map]
static FILE_OPEN_EVENTS: RingBuf = RingBuf::with_byte_size(1024 * 1024, 0);

/// Per-CPU scratch for building one `FileOpenEvent` (see `EXEC_SCRATCH`).
#[map]
static OPEN_SCRATCH: PerCpuArray<FileOpenEvent> = PerCpuArray::with_max_entries(1, 0);

/// Offsets of the `syscalls:sys_enter_openat` tracepoint (`x86_64`). Standard, stable format of
/// the `syscalls:*` subsystem (documented, unlike `sched:*` tracepoints whose layout can vary
/// more): an 8-byte common header, `__syscall_nr` (4 bytes + padding), then the syscall
/// arguments aligned on 8 bytes each — `dfd`(16), `filename`(24), `flags`(32), `mode`(40).
/// Verified on 2026-09-16 on Alpine (kernel 6.18.50-0-virt, `x86_64`) via
/// `/sys/kernel/tracing/events/syscalls/sys_enter_openat/format`.
///
/// `filename` is the raw path passed by the caller, not resolved in the kernel. `dfd` travels
/// with it in the event (wire v30), and the userspace normalizer resolves a relative path
/// against it; a process that has exited by then leaves the raw path, as before.
///
/// On i686, no padding between arguments (all 4-byte `int`s/pointers, packed
/// consecutively): `dfd`(12), `filename`(16), `flags`(20), `mode`(24) — verified on
/// 2026-08-19 via `/sys/kernel/debug/tracing/events/syscalls/sys_enter_openat/format` on the
/// target i686 kernel (Debian 12 Bookworm, `6.1.0-52-686-pae`). Unlike `x86_64` above, the raw
/// value at this offset occupies 4 bytes, not 8: `arch::CULong` is `u32` there, and
/// `read_ulong_arg` widens it.
const OPENAT_DFD_OFFSET: usize = arg_offset(0);
const OPENAT_FILENAME_PTR_OFFSET: usize = arg_offset(1);
const OPENAT_FLAGS_OFFSET: usize = arg_offset(2);

/// `openat2(dfd, path, how, size)` (5.6+, #349) keeps `dfd` and `path` in `openat`'s slots, but its
/// third argument is a `struct open_how *`, not a flags register. `how->flags` is a `__u64` on
/// every architecture (a fixed ABI struct, so its width does not follow `unsigned long`), read from
/// user memory. `resolve` restricts how the path is walked, not what is opened, so it is not read.
const OPENAT2_HOW_PTR_OFFSET: usize = arg_offset(2);

/// Offsets of the `syscalls:sys_enter_open` tracepoint — the plain `open(2)` syscall, one
/// argument short of `openat` above (no leading `dfd`), so `filename`/`flags` land 8 bytes
/// (`x86_64/aarch64`) / 4 bytes (i686) earlier. Needed because musl — and every busybox applet
/// linked against it, `cat` included — still issues `open(2)` directly; glibc has rewritten
/// `open()` to call `openat(AT_FDCWD, ...)` internally since 2.26, which is why this gap did
/// not show up on the glibc lab machines. Attaching only `sys_enter_openat`
/// therefore captured zero file-open events on Alpine — confirmed via
/// `strace -e trace=open,openat cat /etc/hostname` showing a bare `open()`, then via
/// `/sys/kernel/tracing/events/syscalls/sys_enter_open/format` on 2026-09-16 (same kernel as
/// above): `filename`(16), `flags`(24), `mode`(32). i686 offsets are inferred by the same
/// 4-byte shift from the verified `sys_enter_openat` i686 layout, not independently confirmed
/// on hardware.
const OPEN_FILENAME_PTR_OFFSET: usize = arg_offset(0);
const OPEN_FLAGS_OFFSET: usize = arg_offset(1);

/// The "directory fd" of a path that is relative to the working directory (`fcntl.h`).
const AT_FDCWD: i32 = -100;

#[inline(always)]
pub fn sys_enter_openat<const TC: bool>(raw: &RawTracePointContext, ctx: TracePointContext) -> u32 {
    into_ret(try_sys_enter_openat::<TC>(raw, ctx))
}

#[inline(always)]
fn try_sys_enter_openat<const TC: bool>(
    raw: &RawTracePointContext,
    ctx: TracePointContext,
) -> Result<u32, u32> {
    let filename_ptr: u64 = unsafe {
        ctx.read_ulong_arg(OPENAT_FILENAME_PTR_OFFSET)
            .map_err(|_| 1u32)?
    };

    let flags: i64 = unsafe { ctx.read_long_arg(OPENAT_FLAGS_OFFSET).map_err(|_| 1u32)? };

    // The first argument is an `int`: the kernel sign-extends it into the 8-byte slot, so the
    // low 32 bits are the value (`AT_FDCWD` is -100).
    let dfd = unsafe { ctx.read_long_arg(OPENAT_DFD_OFFSET).map_err(|_| 1u32)? } as i32;

    emit_file_open_event::<TC>(raw, filename_ptr, flags, dfd)
}

#[inline(always)]
pub fn sys_enter_openat2<const TC: bool>(
    raw: &RawTracePointContext,
    ctx: TracePointContext,
) -> u32 {
    into_ret(try_sys_enter_openat2::<TC>(raw, ctx))
}

#[inline(always)]
fn try_sys_enter_openat2<const TC: bool>(
    raw: &RawTracePointContext,
    ctx: TracePointContext,
) -> Result<u32, u32> {
    let filename_ptr: u64 = unsafe {
        ctx.read_ulong_arg(OPENAT_FILENAME_PTR_OFFSET)
            .map_err(|_| 1u32)?
    };

    let how_ptr: u64 = unsafe {
        ctx.read_ulong_arg(OPENAT2_HOW_PTR_OFFSET)
            .map_err(|_| 1u32)?
    };
    let flags = read_openat2_flags(how_ptr);

    // `dfd` sits in the same slot as for `openat`, and is likewise a sign-extended `int`.
    let dfd = unsafe { ctx.read_long_arg(OPENAT_DFD_OFFSET).map_err(|_| 1u32)? } as i32;

    emit_file_open_event::<TC>(raw, filename_ptr, flags, dfd)
}

/// The open flags of an `openat2(2)`: `how->flags`, read from the caller's `struct open_how`. An
/// unreadable `how` does not drop the event — it yields [`sensor_linux_wire::FILE_OPEN_FLAGS_UNREAD`]
/// so the open is still emitted and the path filter cannot drop it as a read (#349).
#[inline(always)]
fn read_openat2_flags(how_ptr: u64) -> i64 {
    // SAFETY: `how_ptr` is the caller's `struct open_how *` (user memory); the read goes through
    // `bpf_probe_read_user`, which returns Err on a bad address instead of faulting. `flags` is the
    // struct's first field, a `__u64`, so a `u64` read at its base is in bounds.
    let how_flags = unsafe { bpf_probe_read_user(how_ptr as *const u64) }.ok();
    openat2_event_flags(how_flags)
}

#[inline(always)]
pub fn sys_enter_open<const TC: bool>(raw: &RawTracePointContext, ctx: TracePointContext) -> u32 {
    into_ret(try_sys_enter_open::<TC>(raw, ctx))
}

#[inline(always)]
fn try_sys_enter_open<const TC: bool>(
    raw: &RawTracePointContext,
    ctx: TracePointContext,
) -> Result<u32, u32> {
    let filename_ptr: u64 = unsafe {
        ctx.read_ulong_arg(OPEN_FILENAME_PTR_OFFSET)
            .map_err(|_| 1u32)?
    };

    let flags: i64 = unsafe { ctx.read_long_arg(OPEN_FLAGS_OFFSET).map_err(|_| 1u32)? };

    // `open(2)` has no directory fd: the path is relative to the working directory.
    emit_file_open_event::<TC>(raw, filename_ptr, flags, AT_FDCWD)
}

/// Shared by `sys_enter_openat`, `sys_enter_openat2` and `sys_enter_open` above: all land on the
/// same `FileOpenEvent` shape/`FILE_OPEN_EVENTS` ring buffer, and differ only in where
/// `filename`/`flags` sit (`openat2` reads its flags from `struct open_how`, the others from the
/// tracepoint record). The path filter runs in
/// `raw_file_open_filter`, reached by a tail call (#351).
// Inlined down to `raw_sys_enter`: the verifier allows a tail call only in a function that
// returns `int` (6.1, #351), and a Rust `Result` comes back through memory.
#[inline(always)]
fn emit_file_open_event<const TC: bool>(
    raw: &RawTracePointContext,
    filename_ptr: u64,
    flags: i64,
    dfd: i32,
) -> Result<u32, u32> {
    if TC {
        build_file_open_event::<true>(raw, filename_ptr, flags, dfd)
    } else {
        emit_file_open_event_inline(raw, filename_ptr, flags, dfd)
    }
}

/// `emit_file_open_event` for the inline router, out of line as LLVM leaves it on `main`: inlined
/// into `raw_sys_enter` with the other file handlers, it took the router past 700k verified
/// instructions on 7.2 (#351).
#[inline(never)]
fn emit_file_open_event_inline(
    raw: &RawTracePointContext,
    filename_ptr: u64,
    flags: i64,
    dfd: i32,
) -> Result<u32, u32> {
    build_file_open_event::<false>(raw, filename_ptr, flags, dfd)
}

/// The body of `emit_file_open_event`, for both routers.
#[inline(always)]
fn build_file_open_event<const TC: bool>(
    raw: &RawTracePointContext,
    filename_ptr: u64,
    flags: i64,
    dfd: i32,
) -> Result<u32, u32> {
    let pid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if is_agent_own_pid(pid) {
        return Ok(0);
    }

    let comm = bpf_get_current_comm().map_err(|_| 1u32)?;
    let uid_gid = aya_ebpf::helpers::bpf_get_current_uid_gid();

    // Assemble in per-CPU scratch, then one `output` copy — a struct literal on
    // the stack leaves interior padding uninitialised, and `entry.write` copying
    // that into the ring buffer is rejected by the verifier on pre-6.6 kernels.
    let e = OPEN_SCRATCH.get_ptr_mut(0).ok_or(1u32)?;
    unsafe {
        core::ptr::write_bytes(e, 0, 1);

        fill_event_meta(&mut (*e).meta, pid, uid_gid, &comm);
        (*e).flags = flags as u32;
        (*e).dfd = dfd;

        if filename_ptr != 0
            && let Ok(path) =
                bpf_probe_read_user_str_bytes(filename_ptr as *const u8, &mut (*e).path)
        {
            // The inline router filters here, on the slice the helper returned, as before #351.
            if !TC && is_filtered_path(path, flags, false) {
                return Ok(0);
            }
            (*e).path_len = path.len() as u16;
        }

        // Does not return when the slot holds `raw_file_open_filter`. An empty slot (userspace
        // has not filled it) falls through, and the event goes out unfiltered.
        if TC {
            FILE_FILTER_PROGS.tail_call(raw, file_filter::OPEN);
            store_open_cwd(e);
            output_file_open_event(&*e);
        } else {
            store_open_cwd(e);
            output_file_open_event(&*e);
        }
    }

    Ok(0)
}

// The caller's working directory for a relative open (agent#443 thread). Userspace sets these
// from the kernel's BTF (`btf.rs`, `OpenCwdOffsets`) and `OPEN_CWD_ENABLED` only when all seven
// were found; left at zero the probe stores nothing and the normalizer resolves a relative path
// from `/proc/<pid>/cwd`, as before.
#[unsafe(no_mangle)]
static OPEN_CWD_ENABLED: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static OPEN_CWD_TASK_FS_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static OPEN_CWD_FS_PWD_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static OPEN_CWD_PATH_MNT_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static OPEN_CWD_PATH_DENTRY_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static OPEN_CWD_FS_ROOT_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static OPEN_CWD_DENTRY_PARENT_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static OPEN_CWD_DENTRY_NAME_PTR_OFFSET: Global<u32> = Global::new(0);

/// One step of the working directory's name walk.
enum CwdStep {
    /// A name was stored; the walk goes on from this parent dentry.
    Parent(*const u8),
    /// The filesystem root was reached: the directories stored so far are the whole path.
    Root,
    /// A read failed or the name did not fit: the walk is abandoned.
    Abandon,
}

/// Reads one directory name of the walk into `slot` and the dentry above it.
///
/// # Safety
/// `current` is the working directory's dentry or one of its parents, and `slot` points at a
/// writable slot of the event's path buffer.
#[inline(always)]
unsafe fn cwd_step(current: *const u8, slot: *mut [u8; OPEN_CWD_SLOT_LEN]) -> CwdStep {
    // SAFETY: every kernel read goes through `bpf_probe_read_kernel`/`_str_bytes` at the
    // BTF-resolved offsets and fails instead of faulting; `slot` is a constant-offset slot of
    // the per-CPU scratch, written only by the string read.
    unsafe {
        let Ok(parent) = bpf_probe_read_kernel(
            current
                .add(OPEN_CWD_DENTRY_PARENT_OFFSET.load() as usize)
                .cast::<*const u8>(),
        ) else {
            return CwdStep::Abandon;
        };
        // A filesystem root is its own parent.
        if parent == current || parent.is_null() {
            return CwdStep::Root;
        }
        let Ok(name) = bpf_probe_read_kernel(
            current
                .add(OPEN_CWD_DENTRY_NAME_PTR_OFFSET.load() as usize)
                .cast::<*const u8>(),
        ) else {
            return CwdStep::Abandon;
        };
        match bpf_probe_read_kernel_str_bytes(name, &mut *slot) {
            // The name filled the slot: it may be cut, so the path would be wrong.
            Ok(bytes) if bytes.len() >= OPEN_CWD_SLOT_LEN - 1 => CwdStep::Abandon,
            Ok(_) => CwdStep::Parent(parent),
            Err(_) => CwdStep::Abandon,
        }
    }
}

/// Stores the working directory of the opening process in the second half of the event's path
/// buffer, for a relative path opened with `AT_FDCWD` (agent#443 thread). Userspace used to read
/// `/proc/<pid>/cwd` when it normalized the event, which races the process: a shell that wrote
/// `cron.d/x` and then ran `cd /` had the path joined to `/`, a wrong absolute path no rule
/// matches. Here the directory is read at the open, from the task's `fs->pwd`.
///
/// The names go one per slot, the directory first and its parents after it, to the root: a
/// constant-offset slot each, since the verifier refuses a variable-offset copy into one
/// buffer. `cwd` is set only when the walk was complete and the directory is on the mount of the
/// process's root and ends at its root dentry (a directory below another mount would miss its
/// mount point's prefix, which is the wrong-path failure again); in every other case the slots
/// are cleared and `cwd` stays zero.
///
/// # Safety
/// `e` points at the per-CPU open scratch holding a finished event.
#[inline(always)]
#[allow(
    unused_assignments,
    reason = "the sixth `step!` moves to a parent that nothing reads: the walk ends there"
)]
unsafe fn store_open_cwd(e: *mut FileOpenEvent) {
    if OPEN_CWD_ENABLED.load() == 0 {
        return;
    }
    // SAFETY: `e` is the caller's valid scratch entry; the kernel reads below are
    // `bpf_probe_read_kernel`s of pointers each checked for null before the next read.
    unsafe {
        let len = (*e).path_len as usize;
        if (*e).dfd != AT_FDCWD || len == 0 || len >= OPEN_CWD_OFFSET || (*e).path[0] == b'/' {
            return;
        }
        let task = bpf_get_current_task() as *const u8;
        let Ok(fs) = bpf_probe_read_kernel(
            task.add(OPEN_CWD_TASK_FS_OFFSET.load() as usize)
                .cast::<*const u8>(),
        ) else {
            return;
        };
        if fs.is_null() {
            return;
        }
        let pwd = fs.add(OPEN_CWD_FS_PWD_OFFSET.load() as usize);
        let (Ok(mnt), Ok(dentry)) = (
            bpf_probe_read_kernel(
                pwd.add(OPEN_CWD_PATH_MNT_OFFSET.load() as usize)
                    .cast::<*const u8>(),
            ),
            bpf_probe_read_kernel(
                pwd.add(OPEN_CWD_PATH_DENTRY_OFFSET.load() as usize)
                    .cast::<*const u8>(),
            ),
        ) else {
            return;
        };
        if mnt.is_null() || dentry.is_null() {
            return;
        }
        // The process's own root: the working directory is only a path from `/` when it is on
        // the mount the root is on (a directory below another mount would miss its mount
        // point's prefix, a wrong path again), and the walk must end at the root's dentry (a
        // chrooted process has another one). `fs->root` is a `struct path` like `fs->pwd`.
        let root = fs.add(OPEN_CWD_FS_ROOT_OFFSET.load() as usize);
        let (Ok(root_mnt), Ok(root_dentry)) = (
            bpf_probe_read_kernel(
                root.add(OPEN_CWD_PATH_MNT_OFFSET.load() as usize)
                    .cast::<*const u8>(),
            ),
            bpf_probe_read_kernel(
                root.add(OPEN_CWD_PATH_DENTRY_OFFSET.load() as usize)
                    .cast::<*const u8>(),
            ),
        ) else {
            return;
        };
        if mnt != root_mnt {
            return;
        }

        let slots = (*e)
            .path
            .as_mut_ptr()
            .add(OPEN_CWD_OFFSET)
            .cast::<[u8; OPEN_CWD_SLOT_LEN]>();
        let mut current = dentry;
        let mut depth = 0u32;
        let mut complete = false;
        // One step per slot, each at a constant slot address; a step that reaches the root or
        // fails leaves the labeled block. The macro lives inside the block: labels are hygienic.
        'walk: {
            macro_rules! step {
                ($slot:expr) => {
                    match cwd_step(current, slots.add($slot)) {
                        CwdStep::Parent(parent) => {
                            depth += 1;
                            current = parent;
                        }
                        CwdStep::Root => {
                            // The filesystem root of this mount; it is the whole path only if it
                            // is the process's root.
                            complete = current == root_dentry;
                            break 'walk;
                        }
                        CwdStep::Abandon => break 'walk,
                    }
                };
            }
            const _: () = assert!(OPEN_CWD_SLOTS == 6, "one `step!` per slot");
            step!(0);
            step!(1);
            step!(2);
            step!(3);
            step!(4);
            step!(5);
            // All six slots are full: the root has not been seen, so the path is not whole.
        }
        if complete {
            (*e).cwd = OPEN_CWD_COMPLETE | depth;
        } else {
            core::ptr::write_bytes(slots.cast::<u8>(), 0, OPEN_CWD_SLOTS * OPEN_CWD_SLOT_LEN);
        }
    }
}

/// The tail of every `open` event (#351): runs the path filter on the event the handler left in
/// `OPEN_SCRATCH`, then outputs it. Its own program, so the verifier walks the path scan once
/// here rather than once per state that reaches the handler inside `raw_sys_enter`. Never
/// attached: `raw_sys_enter` reaches it through `FILE_FILTER_PROGS`.
#[raw_tracepoint(tracepoint = "sys_enter")]
pub fn raw_file_open_filter(_ctx: RawTracePointContext) -> u32 {
    let Some(e) = OPEN_SCRATCH.get_ptr_mut(0) else {
        return 0;
    };
    // SAFETY: the per-CPU scratch the tail-calling handler just filled; a tail call runs on the
    // same CPU with preemption still off, so nothing wrote it in between.
    unsafe {
        finish_file_open_event(e);
    }
    0
}

/// One `output` copy of a finished event into `FILE_OPEN_EVENTS`, counting a full ring.
#[inline(always)]
fn output_file_open_event(e: &FileOpenEvent) {
    if FILE_OPEN_EVENTS.output::<FileOpenEvent>(e, 0).is_err() {
        crate::count_ring_drop(sensor_linux_wire::ring::FILE_OPEN);
    }
}

// The relative sysfs read filter (agent#334). Userspace sets these from the kernel's BTF
// (`btf.rs`, `SysfsOpenOffsets`) and `SYSFS_OPEN_ENABLED` only when all seven were found; left at
// zero the filter reads nothing and every relative open is emitted, as before.
#[unsafe(no_mangle)]
static SYSFS_OPEN_ENABLED: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static SYSFS_OPEN_TASK_FILES_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static SYSFS_OPEN_FILES_FDT_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static SYSFS_OPEN_FDT_MAX_FDS_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static SYSFS_OPEN_FDT_FD_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static SYSFS_OPEN_FILE_INODE_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static SYSFS_OPEN_INODE_SB_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static SYSFS_OPEN_SB_MAGIC_OFFSET: Global<u32> = Global::new(0);

/// `SYSFS_MAGIC` (`include/uapi/linux/magic.h`), the `s_magic` of every sysfs superblock.
const SYSFS_MAGIC: u64 = 0x6265_6572;

/// Whether a finished event is a read of one name relative to a directory descriptor on sysfs
/// (agent#334): what systemd's device enumeration opens by the thousand, `openat(dirfd,
/// "uevent")`, which the prefix rules cannot see as `/sys/...`. On an idle Fedora 43 host, 46 % of
/// the `file_open` events were these.
///
/// The name test comes first ([`is_single_name_read`]): a name that could leave the directory, a
/// write, `AT_FDCWD` and the plain `open(2)` are emitted without a kernel read. Then the
/// descriptor's file is read from the task's fd table, `current->files->fdt->fd[dfd]`, and its
/// superblock's magic compared. Any read that fails, a descriptor past `max_fds` or an empty slot
/// emits the event: the filter only drops what it has proved is on sysfs.
///
/// Runs only in `raw_file_open_filter`, the tail-called program with its own verifier budget.
/// The inline router (`raw_sys_enter`, the fallback for kernels that refuse the tail-call
/// router) does not call it: it sits within about 110k instructions of `verify_probes`' 700k
/// ceiling on 6.1, and there these opens are emitted as before.
///
/// # Safety
/// `e` points at the per-CPU open scratch holding a finished event.
#[inline(always)]
unsafe fn is_sysfs_relative_read(e: *const FileOpenEvent) -> bool {
    if SYSFS_OPEN_ENABLED.load() == 0 {
        return false;
    }
    // SAFETY: the caller's valid scratch entry; every kernel read goes through
    // `bpf_probe_read_kernel` at a BTF-resolved offset and fails instead of faulting, and each
    // pointer is checked for null before the next read.
    unsafe {
        let dfd = (*e).dfd;
        if dfd < 0 {
            return false;
        }
        // Masked as in `stored_path_filtered`, then cut to the name test's bound.
        let len = usize::from((*e).path_len) & (MAX_PATH_LEN - 1);
        if len > SINGLE_NAME_MAX {
            return false;
        }
        let name = core::slice::from_raw_parts((*e).path.as_ptr(), len);
        if !is_single_name_read(name, i64::from((*e).flags)) {
            return false;
        }

        let task = bpf_get_current_task() as *const u8;
        let Some(files) = read_kernel_ulong(task.add(SYSFS_OPEN_TASK_FILES_OFFSET.load() as usize))
        else {
            return false;
        };
        if files == 0 {
            return false;
        }
        let Some(fdt) = read_kernel_ulong(
            (files as *const u8).add(SYSFS_OPEN_FILES_FDT_OFFSET.load() as usize),
        ) else {
            return false;
        };
        if fdt == 0 {
            return false;
        }
        let fdt = fdt as *const u8;
        let Ok(max_fds) = bpf_probe_read_kernel(
            fdt.add(SYSFS_OPEN_FDT_MAX_FDS_OFFSET.load() as usize)
                .cast::<u32>(),
        ) else {
            return false;
        };
        if dfd as u32 >= max_fds {
            return false;
        }
        let Some(fds) = read_kernel_ulong(fdt.add(SYSFS_OPEN_FDT_FD_OFFSET.load() as usize)) else {
            return false;
        };
        if fds == 0 {
            return false;
        }
        let Some(file) = read_kernel_ulong(
            (fds as *const u8).add((u64::from(dfd as u32) * ULONG_SIZE) as usize),
        ) else {
            return false;
        };
        if file == 0 {
            return false;
        }
        let Some(inode) = read_kernel_ulong(
            (file as *const u8).add(SYSFS_OPEN_FILE_INODE_OFFSET.load() as usize),
        ) else {
            return false;
        };
        if inode == 0 {
            return false;
        }
        let Some(sb) =
            read_kernel_ulong((inode as *const u8).add(SYSFS_OPEN_INODE_SB_OFFSET.load() as usize))
        else {
            return false;
        };
        if sb == 0 {
            return false;
        }
        read_kernel_ulong((sb as *const u8).add(SYSFS_OPEN_SB_MAGIC_OFFSET.load() as usize))
            == Some(SYSFS_MAGIC)
    }
}

/// The filter and the output of a finished `open` event: what `raw_file_open_filter` does after
/// the tail call (#351). The inline router filters in `build_file_open_event` instead, by path
/// only.
///
/// # Safety
/// `e` points at the per-CPU open scratch holding a finished event.
#[inline(always)]
unsafe fn finish_file_open_event(e: *mut FileOpenEvent) {
    // SAFETY: the caller's valid scratch entry; the working directory is stored only once the
    // event has passed the filter, so a dropped open costs no walk.
    unsafe {
        if stored_path_filtered(&(*e).path, (*e).path_len, i64::from((*e).flags), false)
            || is_sysfs_relative_read(e)
        {
            return;
        }
        store_open_cwd(e);
        output_file_open_event(&*e);
    }
}
