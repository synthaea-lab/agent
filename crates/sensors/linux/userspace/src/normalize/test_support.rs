//! Wire-side literals shared by the mapping tests of every `normalize` module.

use sensor_linux_wire as wire;

pub(super) fn wire_meta(comm: &[u8]) -> wire::EventMeta {
    let mut c = [0u8; wire::TASK_COMM_LEN];
    c[..comm.len()].copy_from_slice(comm);
    wire::EventMeta {
        pid: 42,
        ppid: 7,
        uid: 1000,
        gid: 1000,
        timestamp_ns: 1_000,
        comm: c,
        cgroup_id: 0,
        process_generation: 0,
        parent_generation: 0,
    }
}
