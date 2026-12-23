//! UDP send (issue #263 Phase 2)

use aya_ebpf::{
    helpers::{bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_probe_read_user},
    macros::map,
    maps::{PerCpuArray, RingBuf},
    programs::TracePointContext,
};
use sensor_linux_wire::{MAX_SENDMSG_IOV, UdpSendEvent};

use crate::{
    AF_INET, AF_INET6,
    arch::{SyscallRecord, arg_offset},
    fill_event_meta, into_ret,
};

/// Ring buffer shared with userspace for `sendto` / `sendmsg` / `sendmmsg` events.
#[map]
static UDP_SEND_EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// Per-CPU scratch for building one `UdpSendEvent` (see `EXEC_SCRATCH`).
#[map]
static UDP_SEND_SCRATCH: PerCpuArray<UdpSendEvent> = PerCpuArray::with_max_entries(1, 0);

/// Offsets of the `syscalls:sys_enter_sendto` tracepoint (`x86_64`/`aarch64`): `fd`(16),
/// `buff`(24), `len`(32), `flags`(40), `addr`(48), `addr_len`(56). Verified on
/// 2026-09-22 on Alpine (kernel 6.18.50-0-virt, `x86_64`) via
/// `/sys/kernel/tracing/events/syscalls/sys_enter_sendto/format`.
///
/// i686: inferred, not independently verified (see `sys_enter_open`'s i686 note).
pub(crate) const SENDTO_FD_OFFSET: usize = arg_offset(0);
pub(crate) const SENDTO_BUF_OFFSET: usize = arg_offset(1);
pub(crate) const SENDTO_LEN_OFFSET: usize = arg_offset(2);
pub(crate) const SENDTO_ADDR_PTR_OFFSET: usize = arg_offset(4);
const SENDMSG_MSG_PTR_OFFSET: usize = arg_offset(1);

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct UserMsghdr {
    pub(crate) msg_name: u64,
    pub(crate) msg_namelen: u32,
    pub(crate) _pad: u32,
    pub(crate) msg_iov: u64,
    pub(crate) msg_iovlen: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
pub(crate) struct UserIovec {
    pub(crate) iov_base: u64,
    pub(crate) iov_len: u64,
}

pub fn sys_enter_sendto(ctx: TracePointContext) -> u32 {
    into_ret(try_sys_enter_sendto(ctx))
}

/// `sendmsg(fd, msg, flags)` and `sendmmsg(fd, msgvec, vlen, flags)` share `arg(1)` as a pointer
/// to `struct msghdr` (`mmsghdr` begins with `struct msghdr msg_hdr` at offset 0).
pub fn sys_enter_sendmsg(ctx: TracePointContext) -> u32 {
    into_ret(try_sys_enter_sendmsg(ctx))
}

/// Mirrors `try_sys_enter_connect`/`try_sys_enter_bind` (`connect.rs`, `bind.rs`) for the
/// address read — same family filter, same raw-byte address read (avoids the endianness bug
/// documented on `ConnectEvent`) — plus the requested payload size from `len`.
fn try_sys_enter_sendto(ctx: TracePointContext) -> Result<u32, u32> {
    let len: u64 = unsafe { ctx.read_ulong_arg(SENDTO_LEN_OFFSET).map_err(|_| 1u32)? };

    let addr_ptr: u64 = unsafe {
        ctx.read_ulong_arg(SENDTO_ADDR_PTR_OFFSET)
            .map_err(|_| 1u32)?
    };
    emit_udp_send(addr_ptr, len)
}

fn try_sys_enter_sendmsg(ctx: TracePointContext) -> Result<u32, u32> {
    let msg_ptr: u64 = unsafe {
        ctx.read_ulong_arg(SENDMSG_MSG_PTR_OFFSET)
            .map_err(|_| 1u32)?
    };
    if msg_ptr == 0 {
        return Ok(0);
    }
    let hdr: UserMsghdr = match unsafe { bpf_probe_read_user(msg_ptr as *const UserMsghdr) } {
        Ok(h) => h,
        Err(_) => return Ok(0),
    };
    if hdr.msg_name == 0 || hdr.msg_iov == 0 || hdr.msg_iovlen == 0 {
        return Ok(0);
    }

    let mut total: u64 = 0;
    let iov_stride = core::mem::size_of::<UserIovec>() as u64;
    for i in 0..MAX_SENDMSG_IOV {
        if (i as u64) >= hdr.msg_iovlen {
            break;
        }
        let iov_ptr = hdr.msg_iov.saturating_add((i as u64) * iov_stride);
        let Ok(iov) = (unsafe { bpf_probe_read_user(iov_ptr as *const UserIovec) }) else {
            break;
        };
        total = total.saturating_add(iov.iov_len);
    }
    emit_udp_send(hdr.msg_name, total)
}

fn emit_udp_send(addr_ptr: u64, len: u64) -> Result<u32, u32> {
    // NULL addr: a connected-socket send (or plain `send(2)`, which glibc issues as
    // `sendto(fd, buf, len, flags, NULL, 0)`) — no destination to report, same
    // treatment as `connect`/`bind`'s own null-address check.
    if addr_ptr == 0 {
        return Ok(0);
    }

    let family: u16 = match unsafe { bpf_probe_read_user(addr_ptr as *const u16) } {
        Ok(f) => f,
        Err(_) => return Ok(0),
    };
    if family != AF_INET && family != AF_INET6 {
        return Ok(0);
    }

    let comm = bpf_get_current_comm().map_err(|_| 1u32)?;
    let uid_gid = aya_ebpf::helpers::bpf_get_current_uid_gid();

    let port_be: u16 =
        unsafe { bpf_probe_read_user((addr_ptr + 2) as *const u16).map_err(|_| 1u32)? };
    let (v4, v6): ([u8; 4], [u8; 16]) = if family == AF_INET {
        (
            unsafe { bpf_probe_read_user((addr_ptr + 4) as *const [u8; 4]).map_err(|_| 1u32)? },
            [0u8; 16],
        )
    } else {
        ([0u8; 4], unsafe {
            bpf_probe_read_user((addr_ptr + 8) as *const [u8; 16]).map_err(|_| 1u32)?
        })
    };

    let e = UDP_SEND_SCRATCH.get_ptr_mut(0).ok_or(1u32)?;
    unsafe {
        core::ptr::write_bytes(e, 0, 1);

        fill_event_meta(
            &mut (*e).meta,
            (bpf_get_current_pid_tgid() >> 32) as u32,
            uid_gid,
            &comm,
        );
        (*e).is_ipv6 = family == AF_INET6;
        (*e).dport = u16::from_be(port_be);
        (*e).daddr_v4 = v4;
        (*e).daddr_v6 = v6;
        (*e).size = len as u32;

        if UDP_SEND_EVENTS.output::<UdpSendEvent>(&*e, 0).is_err() {
            crate::count_ring_drop(sensor_linux_wire::ring::UDP_SEND);
        }
    }

    Ok(0)
}
