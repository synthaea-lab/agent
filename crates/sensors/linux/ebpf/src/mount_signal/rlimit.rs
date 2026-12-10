//! `prlimit64(2)` setting `RLIMIT_CPU` or `RLIMIT_AS` on a process of a listed security unit
//! (#529). The `prlimit` command is already read from its exec (`check_security_tool_prlimit`
//! in the rules crate); this probe sees the syscall itself, so a renamed copy of the binary or
//! any program calling it directly (`resource.prlimit` in Python) is no longer invisible.

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_probe_read_user},
    macros::map,
    maps::RingBuf,
    programs::TracePointContext,
};
use sensor_linux_wire::RlimitEvent;

use super::signal::watched_tool_sigcgt;
use crate::{
    arch::{SyscallRecord, arg_offset},
    fill_event_meta, into_ret,
};

/// Ring buffer shared with userspace for `prlimit64(2)` events that pass the filter below. A
/// limit set on a security tool is rare, so the ring is small.
#[map]
static RLIMIT_EVENTS: RingBuf = RingBuf::with_byte_size(16 * 1024, 0);

/// `RLIMIT_CPU` and `RLIMIT_AS` (`<asm-generic/resource.h>`), the same on `x86_64`, i686 and
/// aarch64. The two limits that make the kernel end the tool (`SIGKILL` past the hard CPU
/// limit) or starve it (every allocation fails).
const RLIMIT_CPU: u32 = 0;
const RLIMIT_AS: u32 = 9;

/// Offsets of the `syscalls:sys_enter_prlimit64` tracepoint: `pid`, `resource`, `new_rlim`,
/// `old_rlim`, assumed standard layout like `PRCTL_OPTION_OFFSET`; verify against
/// `/sys/kernel/tracing/events/syscalls/sys_enter_prlimit64/format`.
const PRLIMIT_PID_OFFSET: usize = arg_offset(0);
const PRLIMIT_RESOURCE_OFFSET: usize = arg_offset(1);
const PRLIMIT_NEW_RLIM_OFFSET: usize = arg_offset(2);

pub fn sys_enter_prlimit64(ctx: TracePointContext) -> u32 {
    into_ret(try_sys_enter_prlimit64(ctx))
}

fn try_sys_enter_prlimit64(ctx: TracePointContext) -> Result<u32, u32> {
    // `pid` and `resource` are an `int` and an `unsigned int`: on 64-bit the register's upper
    // half is unspecified, so keep the low 32 bits.
    let pid = unsafe { ctx.read_ulong_arg(PRLIMIT_PID_OFFSET).map_err(|_| 1u32)? } as u32;
    // `0` is the caller itself (`setrlimit`'s path): not a process acting on another.
    if pid == 0 {
        return Ok(0);
    }
    let resource = unsafe {
        ctx.read_ulong_arg(PRLIMIT_RESOURCE_OFFSET)
            .map_err(|_| 1u32)?
    } as u32;
    if resource != RLIMIT_CPU && resource != RLIMIT_AS {
        return Ok(0);
    }
    // A null `new_rlim` only reads the limit.
    let new_rlim: u64 = unsafe {
        ctx.read_ulong_arg(PRLIMIT_NEW_RLIM_OFFSET)
            .map_err(|_| 1u32)?
    };
    if new_rlim == 0 {
        return Ok(0);
    }
    // `pid` is in the caller's pid namespace and the map holds host tgids: a caller in another
    // namespace can match the wrong entry, which userspace drops (containerised callers).
    if watched_tool_sigcgt(pid).is_none() {
        return Ok(0);
    }
    // A tool limiting itself (a worker thread of the tool) is not an attack on it.
    if (bpf_get_current_pid_tgid() >> 32) as u32 == pid {
        return Ok(0);
    }

    // `struct rlimit64` is two `__u64` on every architecture, i686 included, unlike the
    // `unsigned long` of `struct rlimit`.
    let soft = unsafe { bpf_probe_read_user(new_rlim as *const u64) }.map_err(|_| 1u32)?;
    let hard = unsafe { bpf_probe_read_user((new_rlim + 8) as *const u64) }.map_err(|_| 1u32)?;

    let comm = bpf_get_current_comm().map_err(|_| 1u32)?;
    let uid_gid = aya_ebpf::helpers::bpf_get_current_uid_gid();

    // Reserved in the ring and filled in place: no scratch map, since the sys_enter router
    // is at the kernel's limit of maps per program (see the PR).
    let Some(mut slot) = RLIMIT_EVENTS.reserve::<RlimitEvent>(0) else {
        crate::count_ring_drop(sensor_linux_wire::ring::RLIMIT);
        return Ok(0);
    };
    let e = slot.as_mut_ptr();
    unsafe {
        core::ptr::write_bytes(e, 0, 1);
        fill_event_meta(
            &mut (*e).meta,
            (bpf_get_current_pid_tgid() >> 32) as u32,
            uid_gid,
            &comm,
        );
        (*e).target_pid = pid;
        (*e).resource = resource;
        (*e).soft = soft;
        (*e).hard = hard;
    }
    slot.submit(0);

    Ok(0)
}
