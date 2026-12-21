//! `symlink(2)`, `symlinkat(2)`, `link(2)` and `linkat(2)`: a new name for a file.
//!
//! The read-through-a-link bypass is the reason this exists. An `open` of `/tmp/x` reports
//! `/tmp/x`, never the `/etc/shadow` it points at, and the path filter drops a read under `/tmp`
//! before it reaches a ring. So the credential-read rules see nothing, and the link's creation is
//! the only event that names the target. It also puts a file the attacker controls behind a
//! persistence path or a system binary without ever opening that path for writing.
//!
//! Not part of the `raw_sys_enter` routers: `raw_sys_enter_tc` is at the kernel's limit of 64 maps
//! per program and the inline router at the verifier's budget on 6.1, so, like `prlimit64`, the
//! family has a program of its own (`raw_link_enter` in `raw.rs`) that looks at the same dispatch
//! table and returns at once for any other syscall.

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_uid_gid,
        bpf_probe_read_user_str_bytes,
    },
    macros::map,
    maps::{PerCpuArray, RingBuf},
    programs::TracePointContext,
};
use sensor_linux_wire::{
    DISPATCH_LINK, DISPATCH_LINKAT, DISPATCH_SYMLINK, DISPATCH_SYMLINKAT, FileLinkEvent,
    LINK_KIND_HARDLINK, LINK_KIND_SYMLINK, is_filtered_path,
};

use crate::{
    arch::{SyscallRecord, arg_offset},
    fill_event_meta, into_ret,
};

/// Ring buffer shared with userspace for link events.
#[map]
static FILE_LINK_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Per-CPU scratch for building one `FileLinkEvent` (see `EXEC_SCRATCH`).
#[map]
static LINK_SCRATCH: PerCpuArray<FileLinkEvent> = PerCpuArray::with_max_entries(1, 0);

/// `AT_FDCWD`, the "directory fd" `symlink(2)` and `link(2)` imply and a `*at` caller passes to
/// mean the working directory. Userspace resolves a relative path against it.
const AT_FDCWD: i32 = -100;

/// The argument layouts of the four `syscalls:sys_enter_*` records, `x86_64`/`aarch64` (the
/// standard layout of `syscalls:*`: the arguments in order from offset 16, see `sys_enter_openat`
/// in `open.rs`; i686 is the same rule with 4-byte slots, not independently verified):
///
/// - `symlink(oldname, newname)`: `oldname`(16) is the target, `newname`(24) the link.
/// - `symlinkat(oldname, newdfd, newname)`: `oldname`(16), `newdfd`(24), `newname`(32).
/// - `link(oldname, newname)`: `oldname`(16), `newname`(24).
/// - `linkat(olddfd, oldname, newdfd, newname, flags)`: `olddfd`(16), `oldname`(24),
///   `newdfd`(32), `newname`(40), `flags`(48).
const ARG0: usize = arg_offset(0);
const ARG1: usize = arg_offset(1);
const ARG2: usize = arg_offset(2);
const ARG3: usize = arg_offset(3);
const ARG4: usize = arg_offset(4);

/// What one of the four syscalls was asked, in the one shape the event has.
struct LinkArgs {
    kind: u8,
    target_ptr: u64,
    target_dfd: i32,
    link_ptr: u64,
    link_dfd: i32,
    flags: u32,
}

/// `action` is the `SYSCALL_DISPATCH` id the router matched, one of the four
/// `DISPATCH_*` link ids.
pub fn sys_enter_link(ctx: TracePointContext, action: u32) -> u32 {
    into_ret(try_sys_enter_link(ctx, action))
}

fn try_sys_enter_link(ctx: TracePointContext, action: u32) -> Result<u32, u32> {
    let args = link_args(&ctx, action)?;

    let comm = bpf_get_current_comm().map_err(|_| 1u32)?;
    let uid_gid = bpf_get_current_uid_gid();

    let e = LINK_SCRATCH.get_ptr_mut(0).ok_or(1u32)?;
    unsafe {
        core::ptr::write_bytes(e, 0, 1);
        fill_event_meta(
            &mut (*e).meta,
            (bpf_get_current_pid_tgid() >> 32) as u32,
            uid_gid,
            &comm,
        );
        (*e).kind = args.kind;
        (*e).flags = args.flags;
        (*e).target_dfd = args.target_dfd;
        (*e).link_dfd = args.link_dfd;

        // The target is a string (a symlink's content, or the hard link's existing file): never
        // filtered, since a link to `/proc/...` or `/dev/...` is what a rule reads, and a link
        // placed under a filtered prefix is judged on the new name below.
        if args.target_ptr != 0
            && let Ok(target) =
                bpf_probe_read_user_str_bytes(args.target_ptr as *const u8, &mut (*e).target)
        {
            (*e).target_len = target.len() as u16;
        }
        if args.link_ptr != 0
            && let Ok(link) =
                bpf_probe_read_user_str_bytes(args.link_ptr as *const u8, &mut (*e).link_path)
        {
            // A mutation, like a rename's paths: `udev` makes thousands of links under `/dev` at
            // boot and a link under `/tmp`, `/var/tmp` or `/dev/shm` is never dropped.
            if is_filtered_path(link, 0, true) {
                return Ok(0);
            }
            (*e).link_path_len = link.len() as u16;
        }

        if FILE_LINK_EVENTS.output::<FileLinkEvent>(&*e, 0).is_err() {
            crate::count_ring_drop(sensor_linux_wire::ring::FILE_LINK);
        }
    }

    Ok(0)
}

/// The arguments of the syscall `action` names, read from the synthetic `sys_enter` record.
/// `symlink`'s target is never relative to a directory fd (the kernel resolves it from the link's
/// own directory), so it reports `AT_FDCWD` for it; `linkat`'s `olddirfd` is the one target fd.
#[inline(always)]
fn link_args(ctx: &TracePointContext, action: u32) -> Result<LinkArgs, u32> {
    // SAFETY (all reads): `ctx` wraps the `SysEnterRecord` the router filled and each offset is
    // one of its `unsigned long` argument slots.
    let arg = |offset: usize| unsafe { ctx.read_ulong_arg(offset).map_err(|_| 1u32) };
    match action {
        DISPATCH_SYMLINK => Ok(LinkArgs {
            kind: LINK_KIND_SYMLINK,
            target_ptr: arg(ARG0)?,
            target_dfd: AT_FDCWD,
            link_ptr: arg(ARG1)?,
            link_dfd: AT_FDCWD,
            flags: 0,
        }),
        DISPATCH_SYMLINKAT => Ok(LinkArgs {
            kind: LINK_KIND_SYMLINK,
            target_ptr: arg(ARG0)?,
            target_dfd: AT_FDCWD,
            // The fd is an `int` in a register whose upper half is unspecified.
            link_dfd: arg(ARG1)? as i32,
            link_ptr: arg(ARG2)?,
            flags: 0,
        }),
        DISPATCH_LINK => Ok(LinkArgs {
            kind: LINK_KIND_HARDLINK,
            target_ptr: arg(ARG0)?,
            target_dfd: AT_FDCWD,
            link_ptr: arg(ARG1)?,
            link_dfd: AT_FDCWD,
            flags: 0,
        }),
        DISPATCH_LINKAT => Ok(LinkArgs {
            kind: LINK_KIND_HARDLINK,
            target_dfd: arg(ARG0)? as i32,
            target_ptr: arg(ARG1)?,
            link_dfd: arg(ARG2)? as i32,
            link_ptr: arg(ARG3)?,
            flags: arg(ARG4)? as u32,
        }),
        _ => Err(1),
    }
}
