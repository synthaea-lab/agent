//! Populate the eBPF raw-syscall dispatcher from the host syscall ABI.

// The dispatcher is only populated when the probes are embedded; without
// bpf-linker (e.g. the plain `test` CI job) this module is compiled for its
// unit tests alone, so everything below that only `load_embedded` reaches is
// gated on `ebpf_embedded` too, or `-D warnings` rejects it as dead code.
#[cfg(ebpf_embedded)]
use aya::maps::Array;
#[cfg(ebpf_embedded)]
use schema::sensor::SensorError;
#[cfg(all(ebpf_embedded, target_arch = "x86_64"))]
use sensor_linux_wire::SYSCALL_COMPAT_OFFSET;
use sensor_linux_wire::{
    DISPATCH_CONNECT, DISPATCH_COPY_FILE_RANGE, DISPATCH_LINK, DISPATCH_LINKAT, DISPATCH_OPENAT2,
    DISPATCH_PRLIMIT64, DISPATCH_PWRITE64, DISPATCH_PWRITEV, DISPATCH_PWRITEV2, DISPATCH_SENDFILE,
    DISPATCH_SENDMMSG, DISPATCH_SENDMSG, DISPATCH_SENDTO, DISPATCH_SOCKETCALL, DISPATCH_SPLICE,
    DISPATCH_SYMLINK, DISPATCH_SYMLINKAT, DISPATCH_WRITE, DISPATCH_WRITEV,
};

#[cfg(ebpf_embedded)]
use crate::ebpf::err;

/// Handler numbers must match the `raw_sys_enter` match in `ebpf/src/raw.rs`. The three that the
/// UDP/53 capture reacts to are shared constants from the wire crate.
#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
const DISPATCH_ENTRIES: &[(libc::c_long, u32)] = &[
    (libc::SYS_openat, 1),
    (libc::SYS_open, 2),
    (libc::SYS_openat2, DISPATCH_OPENAT2),
    (libc::SYS_connect, DISPATCH_CONNECT),
    (libc::SYS_write, DISPATCH_WRITE),
    (libc::SYS_unlink, 5),
    (libc::SYS_unlinkat, 6),
    (libc::SYS_rename, 7),
    (libc::SYS_renameat, 8),
    (libc::SYS_renameat2, 9),
    (libc::SYS_bind, 10),
    (libc::SYS_chmod, 11),
    (libc::SYS_fchmodat, 12),
    (libc::SYS_chown, 13),
    (libc::SYS_lchown, 14),
    (libc::SYS_fchownat, 15),
    (libc::SYS_sendto, DISPATCH_SENDTO),
    (libc::SYS_listen, 17),
    (libc::SYS_accept, 18),
    (libc::SYS_accept4, 19),
    (libc::SYS_setxattr, 20),
    (libc::SYS_removexattr, 21),
    (libc::SYS_mount, 22),
    (libc::SYS_umount2, 23),
    (libc::SYS_kill, 24),
    (libc::SYS_tgkill, 25),
    (libc::SYS_init_module, 26),
    (libc::SYS_finit_module, 27),
    (libc::SYS_delete_module, 28),
    (libc::SYS_bpf, 29),
    (libc::SYS_prctl, 30),
    (libc::SYS_ptrace, 31),
    (libc::SYS_process_vm_readv, 32),
    (libc::SYS_process_vm_writev, 33),
    (libc::SYS_memfd_create, 34),
    (libc::SYS_setuid, 35),
    (libc::SYS_setgid, 36),
    (libc::SYS_setresuid, 37),
    (libc::SYS_setresgid, 38),
    (libc::SYS_setfsuid, 39),
    (libc::SYS_setfsgid, 40),
    (libc::SYS_capset, 41),
    (libc::SYS_setns, 42),
    (libc::SYS_unshare, 43),
    (libc::SYS_recvfrom, 44),
    (libc::SYS_socket, 45),
    (libc::SYS_prlimit64, DISPATCH_PRLIMIT64),
    (libc::SYS_symlink, DISPATCH_SYMLINK),
    (libc::SYS_symlinkat, DISPATCH_SYMLINKAT),
    (libc::SYS_link, DISPATCH_LINK),
    (libc::SYS_linkat, DISPATCH_LINKAT),
    (libc::SYS_pwrite64, DISPATCH_PWRITE64),
    (libc::SYS_writev, DISPATCH_WRITEV),
    (libc::SYS_pwritev, DISPATCH_PWRITEV),
    (libc::SYS_pwritev2, DISPATCH_PWRITEV2),
    (libc::SYS_sendmsg, DISPATCH_SENDMSG),
    (libc::SYS_sendmmsg, DISPATCH_SENDMMSG),
    (libc::SYS_sendfile, DISPATCH_SENDFILE),
    (libc::SYS_copy_file_range, DISPATCH_COPY_FILE_RANGE),
    (libc::SYS_splice, DISPATCH_SPLICE),
];

/// i386 compat (`int 0x80`) syscall numbers on `x86_64`, populated into
/// `SYSCALL_DISPATCH[SYSCALL_COMPAT_OFFSET + nr]` so compat calls cannot bypass
/// `raw_sys_enter` or the dedicated syscall programs.
#[cfg(target_arch = "x86_64")]
const COMPAT_DISPATCH_ENTRIES: &[(libc::c_long, u32)] = &[
    (295, 1),                        // openat
    (5, 2),                          // open
    (437, DISPATCH_OPENAT2),         // openat2
    (362, DISPATCH_CONNECT),         // connect
    (4, DISPATCH_WRITE),             // write
    (10, 5),                         // unlink
    (301, 6),                        // unlinkat
    (38, 7),                         // rename
    (302, 8),                        // renameat
    (353, 9),                        // renameat2
    (361, 10),                       // bind
    (15, 11),                        // chmod
    (306, 12),                       // fchmodat
    (182, 13),                       // chown
    (212, 13),                       // chown32
    (16, 14),                        // lchown
    (198, 14),                       // lchown32
    (298, 15),                       // fchownat
    (369, DISPATCH_SENDTO),          // sendto
    (363, 17),                       // listen
    (364, 19),                       // accept4
    (226, 20),                       // setxattr
    (235, 21),                       // removexattr
    (21, 22),                        // mount
    (52, 23),                        // umount2
    (37, 24),                        // kill
    (270, 25),                       // tgkill
    (128, 26),                       // init_module
    (350, 27),                       // finit_module
    (129, 28),                       // delete_module
    (357, 29),                       // bpf
    (172, 30),                       // prctl
    (26, 31),                        // ptrace
    (347, 32),                       // process_vm_readv
    (348, 33),                       // process_vm_writev
    (356, 34),                       // memfd_create
    (23, 35),                        // setuid
    (213, 35),                       // setuid32
    (46, 36),                        // setgid
    (214, 36),                       // setgid32
    (164, 37),                       // setresuid
    (208, 37),                       // setresuid32
    (170, 38),                       // setresgid
    (210, 38),                       // setresgid32
    (138, 39),                       // setfsuid
    (215, 39),                       // setfsuid32
    (139, 40),                       // setfsgid
    (216, 40),                       // setfsgid32
    (185, 41),                       // capset
    (346, 42),                       // setns
    (310, 43),                       // unshare
    (371, 44),                       // recvfrom
    (359, 45),                       // socket
    (340, DISPATCH_PRLIMIT64),       // prlimit64
    (83, DISPATCH_SYMLINK),          // symlink
    (304, DISPATCH_SYMLINKAT),       // symlinkat
    (9, DISPATCH_LINK),              // link
    (303, DISPATCH_LINKAT),          // linkat
    (181, DISPATCH_PWRITE64),        // pwrite64
    (146, DISPATCH_WRITEV),          // writev
    (334, DISPATCH_PWRITEV),         // pwritev
    (379, DISPATCH_PWRITEV2),        // pwritev2
    (370, DISPATCH_SENDMSG),         // sendmsg
    (345, DISPATCH_SENDMMSG),        // sendmmsg
    (187, DISPATCH_SENDFILE),        // sendfile
    (239, DISPATCH_SENDFILE),        // sendfile64
    (377, DISPATCH_COPY_FILE_RANGE), // copy_file_range
    (313, DISPATCH_SPLICE),          // splice
    (102, DISPATCH_SOCKETCALL),      // socketcall
];

/// Linux's asm-generic syscall numbers used by native AArch64. Legacy syscalls
/// removed from that ABI (open, unlink, chmod, chown, rename, symlink and link) have no entry;
/// their `*at` equivalents remain routed to the existing handlers.
#[cfg(target_arch = "aarch64")]
const DISPATCH_ENTRIES: &[(libc::c_long, u32)] = &[
    (56, 1),                         // openat
    (437, DISPATCH_OPENAT2),         // openat2
    (203, DISPATCH_CONNECT),         // connect
    (64, DISPATCH_WRITE),            // write
    (35, 6),                         // unlinkat
    (38, 8),                         // renameat
    (276, 9),                        // renameat2
    (200, 10),                       // bind
    (53, 12),                        // fchmodat
    (54, 15),                        // fchownat
    (206, DISPATCH_SENDTO),          // sendto
    (201, 17),                       // listen
    (202, 18),                       // accept
    (242, 19),                       // accept4
    (5, 20),                         // setxattr
    (14, 21),                        // removexattr
    (40, 22),                        // mount
    (39, 23),                        // umount2
    (129, 24),                       // kill
    (131, 25),                       // tgkill
    (105, 26),                       // init_module
    (273, 27),                       // finit_module
    (106, 28),                       // delete_module
    (280, 29),                       // bpf
    (167, 30),                       // prctl
    (117, 31),                       // ptrace
    (270, 32),                       // process_vm_readv
    (271, 33),                       // process_vm_writev
    (279, 34),                       // memfd_create
    (146, 35),                       // setuid
    (144, 36),                       // setgid
    (147, 37),                       // setresuid
    (149, 38),                       // setresgid
    (151, 39),                       // setfsuid
    (152, 40),                       // setfsgid
    (91, 41),                        // capset
    (268, 42),                       // setns
    (97, 43),                        // unshare
    (207, 44),                       // recvfrom
    (198, 45),                       // socket
    (261, DISPATCH_PRLIMIT64),       // prlimit64
    (36, DISPATCH_SYMLINKAT),        // symlinkat
    (37, DISPATCH_LINKAT),           // linkat
    (68, DISPATCH_PWRITE64),         // pwrite64
    (66, DISPATCH_WRITEV),           // writev
    (70, DISPATCH_PWRITEV),          // pwritev
    (287, DISPATCH_PWRITEV2),        // pwritev2
    (211, DISPATCH_SENDMSG),         // sendmsg
    (269, DISPATCH_SENDMMSG),        // sendmmsg
    (71, DISPATCH_SENDFILE),         // sendfile
    (285, DISPATCH_COPY_FILE_RANGE), // copy_file_range
    (76, DISPATCH_SPLICE),           // splice
];

#[cfg(ebpf_embedded)]
pub(crate) fn populate_dispatch(ebpf: &mut aya::Ebpf) -> Result<(), SensorError> {
    let map = ebpf
        .map_mut("SYSCALL_DISPATCH")
        .ok_or_else(|| err("eBPF map SYSCALL_DISPATCH is missing".to_owned()))?;
    let mut dispatch: Array<_, u32> = Array::try_from(map)
        .map_err(|e| err(format!("SYSCALL_DISPATCH is not an array map: {e}")))?;

    for &(syscall_id, action) in DISPATCH_ENTRIES {
        let syscall_id = syscall_id_to_i64(syscall_id);
        if syscall_id < 0 || syscall_id >= i64::from(dispatch.len()) {
            return Err(err(format!(
                "syscall id {syscall_id} does not fit SYSCALL_DISPATCH"
            )));
        }
        dispatch
            .set(syscall_id as u32, &action, 0)
            .map_err(|e| err(format!("populate SYSCALL_DISPATCH[{syscall_id}]: {e}")))?;
    }

    #[cfg(target_arch = "x86_64")]
    for &(syscall_id, action) in COMPAT_DISPATCH_ENTRIES {
        let idx = SYSCALL_COMPAT_OFFSET + syscall_id as u32;
        if idx >= dispatch.len() {
            return Err(err(format!(
                "compat syscall id {syscall_id} does not fit SYSCALL_DISPATCH"
            )));
        }
        dispatch
            .set(idx, &action, 0)
            .map_err(|e| err(format!("populate SYSCALL_DISPATCH[{idx}]: {e}")))?;
    }

    Ok(())
}

#[cfg(all(ebpf_embedded, target_arch = "x86"))]
fn syscall_id_to_i64(syscall_id: libc::c_long) -> i64 {
    i64::from(syscall_id)
}

#[cfg(all(ebpf_embedded, not(target_arch = "x86")))]
fn syscall_id_to_i64(syscall_id: libc::c_long) -> i64 {
    syscall_id
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::{
        DISPATCH_CONNECT, DISPATCH_COPY_FILE_RANGE, DISPATCH_ENTRIES, DISPATCH_LINK,
        DISPATCH_LINKAT, DISPATCH_OPENAT2, DISPATCH_PRLIMIT64, DISPATCH_PWRITE64, DISPATCH_PWRITEV,
        DISPATCH_PWRITEV2, DISPATCH_SENDFILE, DISPATCH_SENDMMSG, DISPATCH_SENDMSG,
        DISPATCH_SOCKETCALL, DISPATCH_SPLICE, DISPATCH_SYMLINK, DISPATCH_SYMLINKAT, DISPATCH_WRITE,
        DISPATCH_WRITEV,
    };

    #[test]
    fn dispatch_actions_are_unique_and_in_range() {
        let mut actions = HashSet::new();
        for &(syscall_id, action) in DISPATCH_ENTRIES {
            assert!((0..1024).contains(&syscall_id));
            assert!((1..=DISPATCH_SPLICE).contains(&action));
            assert!(
                actions.insert(action),
                "duplicate dispatcher action {action}"
            );
        }
        assert!(actions.contains(&1));
        assert!(actions.contains(&DISPATCH_OPENAT2));
        assert!(actions.contains(&DISPATCH_PRLIMIT64));
    }

    /// The link family is routed by what the host ABI has: the four syscalls on x86, only the
    /// `*at` pair on aarch64 (the legacy two do not exist there). A missing entry is a family of
    /// links the sensor never sees, and nothing else would say so.
    #[test]
    fn the_link_family_is_dispatched_on_every_abi_that_has_it() {
        let actions: HashSet<u32> = DISPATCH_ENTRIES.iter().map(|&(_, action)| action).collect();
        assert!(actions.contains(&DISPATCH_SYMLINKAT));
        assert!(actions.contains(&DISPATCH_LINKAT));
        #[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
        {
            assert!(actions.contains(&DISPATCH_SYMLINK));
            assert!(actions.contains(&DISPATCH_LINK));
        }
        #[cfg(target_arch = "aarch64")]
        {
            assert!(!actions.contains(&DISPATCH_SYMLINK));
            assert!(!actions.contains(&DISPATCH_LINK));
        }
    }

    /// A process that writes with `pwrite64`, `writev`, `pwritev` or `pwritev2` instead of `write`
    /// is the same write-volume signal, so each is routed on every ABI, to the number the host's
    /// `libc` gives it (on aarch64 the table holds literals, which this pins).
    #[test]
    fn every_write_family_syscall_is_dispatched_to_its_own_handler() {
        let action_of = |syscall: libc::c_long| {
            DISPATCH_ENTRIES
                .iter()
                .find(|&&(id, _)| id == syscall)
                .map(|&(_, action)| action)
        };
        assert!(action_of(libc::SYS_write).is_some_and(|a| a == DISPATCH_WRITE));
        assert_eq!(action_of(libc::SYS_pwrite64), Some(DISPATCH_PWRITE64));
        assert_eq!(action_of(libc::SYS_writev), Some(DISPATCH_WRITEV));
        assert_eq!(action_of(libc::SYS_pwritev), Some(DISPATCH_PWRITEV));
        assert_eq!(action_of(libc::SYS_pwritev2), Some(DISPATCH_PWRITEV2));
        assert_eq!(action_of(libc::SYS_sendmsg), Some(DISPATCH_SENDMSG));
        assert_eq!(action_of(libc::SYS_sendmmsg), Some(DISPATCH_SENDMMSG));
        assert_eq!(action_of(libc::SYS_sendfile), Some(DISPATCH_SENDFILE));
        assert_eq!(
            action_of(libc::SYS_copy_file_range),
            Some(DISPATCH_COPY_FILE_RANGE)
        );
        assert_eq!(action_of(libc::SYS_splice), Some(DISPATCH_SPLICE));
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn compat_i386_syscalls_cover_core_handlers() {
        use super::COMPAT_DISPATCH_ENTRIES;
        let has = |nr: libc::c_long, expected: u32| {
            COMPAT_DISPATCH_ENTRIES
                .iter()
                .any(|&(id, action)| id == nr && action == expected)
        };
        assert!(has(4, DISPATCH_WRITE));
        assert!(has(37, 24)); // kill
        assert!(has(362, DISPATCH_CONNECT));
        assert!(has(370, DISPATCH_SENDMSG));
        assert!(has(239, DISPATCH_SENDFILE));
        assert!(has(213, 35)); // setuid32
        assert!(has(102, DISPATCH_SOCKETCALL));
    }
}
