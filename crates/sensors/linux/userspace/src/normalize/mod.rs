//! Wire → schema normalization. Pure functions, platform-independent, unit-tested on
//! every CI leg — the Linux-only part of this crate is loading/draining, not this.
//!
//! `boot_epoch_offset_ns` is the difference between the epoch clock and the monotonic
//! clock the probes stamp events with (`bpf_ktime_get_ns`); the sensor computes it
//! once at startup and passes it here so schema timestamps are epoch nanoseconds.

use schema::{ContainerContext, EventMeta, User};
use sensor_linux_wire as wire;

mod file;
mod network;
mod privilege;
mod process;

pub use self::{
    file::{
        file_chmod, file_chown, file_delete, file_link, file_open, file_removexattr, file_rename,
        file_set_time, file_setxattr, file_write, mount,
    },
    network::{
        connect, dns_udp_query, socket_accept, socket_bind, socket_create, socket_listen, udp_recv,
        udp_send,
    },
    privilege::{bpf_operation, cap_set, identity_change, kernel_module, namespace, prctl},
    process::{
        SignalParties, exec, memfd_create, process_vm_read, process_vm_write, ptrace, rlimit,
        signal, signals_lost, tool_moved_out,
    },
};

/// Tripwire: bumping the wire ABI must come here to revisit the mappings below. Raise the
/// number once every mapping in this module has been checked against the new wire structs.
/// What each version changed is listed on [`wire::WIRE_VERSION`]; it is not repeated here.
const _: () = assert!(wire::WIRE_VERSION == 34);

/// Like `wire::comm_str`, but an empty buffer means "not captured" rather than the empty string —
/// the probe leaves `pcomm` zeroed when the fork-lineage map had no entry.
fn comm_opt(comm: &[u8; wire::TASK_COMM_LEN]) -> Option<String> {
    let end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
    (end != 0).then(|| String::from_utf8_lossy(&comm[..end]).into_owned())
}

/// `container` is resolved by the caller: the id from `meta.cgroup_id` (captured
/// kernel-side, resolved against cgroupfs — issue #204) at drain time, `image`/
/// `name` from a cached Docker/containerd socket lookup keyed on that id (issue
/// #80 — both halves of the attribution this crate's doc comment on
/// `ContainerContext` originally deferred).
fn meta(
    meta: &wire::EventMeta,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> EventMeta {
    EventMeta {
        pid: meta.pid,
        ppid: meta.ppid,
        user: User::Unix {
            uid: meta.uid,
            gid: meta.gid,
        },
        timestamp_ns: meta.timestamp_ns.saturating_add(boot_epoch_offset_ns),
        comm: wire::comm_str(&meta.comm),
        container,
        // `0` is the wire's "no stamp" (a `PROC_LINEAGE` miss), which the schema
        // spells `None` so a consumer never mistakes it for a generation (#519).
        process_generation: (meta.process_generation != 0).then_some(meta.process_generation),
        parent_process_generation: (meta.parent_generation != 0).then_some(meta.parent_generation),
    }
}

#[cfg(test)]
mod test_support;
