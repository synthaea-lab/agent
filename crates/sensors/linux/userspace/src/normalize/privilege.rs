//! Records of a process changing what it, or the kernel, may do.

use schema::{
    BpfEvent, CapSetEvent, ContainerContext, Event, IdentityChangeEvent, IdentityChangeKind,
    KernelModuleAction, KernelModuleEvent, NamespaceEvent, NamespaceSyscall, PrctlEvent,
};
use sensor_linux_wire as wire;

use super::meta;

/// `fd_path` is what `event.fd` pointed at when the event was drained (see
/// [`KernelModuleEvent::path`]); the caller resolves it, this stays pure.
#[must_use]
pub fn kernel_module(
    event: &wire::KernelModuleEvent,
    fd_path: Option<String>,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let action = match event.action {
        1 => KernelModuleAction::LoadFd,
        2 => KernelModuleAction::Unload,
        _ => KernelModuleAction::Load,
    };
    let name = if event.name_len > 0 {
        let raw = &event.name[..(event.name_len as usize).min(wire::MAX_MODULE_NAME_LEN)];
        let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
        Some(String::from_utf8_lossy(&raw[..end]).into_owned())
    } else {
        None
    };
    Event::KernelModule(KernelModuleEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        action,
        name,
        fd: (event.fd >= 0).then_some(event.fd),
        path: fd_path.filter(|_| event.action == 1),
        image_len: (event.image_len > 0).then_some(event.image_len),
    })
}

/// Maps a `wire::BpfEvent` to `Event::BpfOperation`; `cmd` is the raw `bpf(2)` command
/// (map create, program load or attach). `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn bpf_operation(
    event: &wire::BpfEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    Event::BpfOperation(BpfEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        cmd: event.cmd,
    })
}

/// Maps a `wire::PrctlEvent` to `Event::Prctl`. The probe only reports `PR_SET_SECUREBITS` and
/// `PR_CAPBSET_DROP`. `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn prctl(
    event: &wire::PrctlEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    Event::Prctl(PrctlEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        option: event.option,
        arg: event.arg,
    })
}

/// Maps a `wire::IdentityChangeEvent` to `Event::IdentityChange`. An unknown `kind` code is read as `SetUid`.
/// `effective` and `saved` are set only for the `setres*` calls. `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn identity_change(
    event: &wire::IdentityChangeEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let (kind, is_res) = match event.kind {
        1 => (IdentityChangeKind::SetGid, false),
        2 => (IdentityChangeKind::SetResUid, true),
        3 => (IdentityChangeKind::SetResGid, true),
        4 => (IdentityChangeKind::SetFsUid, false),
        5 => (IdentityChangeKind::SetFsGid, false),
        _ => (IdentityChangeKind::SetUid, false),
    };
    Event::IdentityChange(IdentityChangeEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        kind,
        real: event.real,
        effective: is_res.then_some(event.effective),
        saved: is_res.then_some(event.saved),
    })
}

/// Maps a `wire::CapSetEvent` to `Event::CapSet`: the target pid and the effective, permitted and inheritable
/// capability sets as bitmasks. `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn cap_set(
    event: &wire::CapSetEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    Event::CapSet(CapSetEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        target_pid: event.target_pid,
        effective: event.effective,
        permitted: event.permitted,
        inheritable: event.inheritable,
    })
}

/// Maps a `wire::NamespaceEvent` to `Event::Namespace`: `syscall` 0 is `setns(2)` (with its `fd`),
/// anything else `unshare(2)` (`fd` is `None`). `boot_epoch_offset_ns` and `container` as in [`file_open`](super::file_open).
#[must_use]
pub fn namespace(
    event: &wire::NamespaceEvent,
    boot_epoch_offset_ns: u64,
    container: Option<ContainerContext>,
) -> Event {
    let is_setns = event.syscall == 0;
    Event::Namespace(NamespaceEvent {
        meta: meta(&event.meta, boot_epoch_offset_ns, container),
        syscall: if is_setns {
            NamespaceSyscall::SetNs
        } else {
            NamespaceSyscall::Unshare
        },
        fd: is_setns.then_some(event.fd),
        flags: event.flags,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::normalize::test_support::wire_meta;

    fn wire_kernel_module(name: &[u8]) -> wire::KernelModuleEvent {
        let mut name_buf = [0u8; wire::MAX_MODULE_NAME_LEN];
        name_buf[..name.len()].copy_from_slice(name);
        wire::KernelModuleEvent {
            meta: wire_meta(b"rmmod"),
            name: name_buf,
            name_len: name.len() as u16,
            fd: -1,
            image_len: 0,
            flags: 0,
            action: 2,
        }
    }

    #[test]
    fn kernel_module_unload_carries_the_name() {
        let event = wire_kernel_module(b"evil_rootkit");
        let Event::KernelModule(e) = kernel_module(&event, None, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.action, KernelModuleAction::Unload);
        assert_eq!(e.name.as_deref(), Some("evil_rootkit"));
        assert_eq!(e.fd, None);
        assert_eq!(e.image_len, None);
    }

    #[test]
    fn kernel_module_load_has_no_name_but_has_image_len() {
        let mut event = wire_kernel_module(b"");
        event.action = 0;
        event.image_len = 4096;
        let Event::KernelModule(e) = kernel_module(&event, None, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.action, KernelModuleAction::Load);
        assert_eq!(e.name, None);
        assert_eq!(e.fd, None);
        assert_eq!(e.image_len, Some(4096));
    }

    #[test]
    fn kernel_module_load_fd_carries_the_fd_not_a_name() {
        let mut event = wire_kernel_module(b"");
        event.action = 1;
        event.fd = 5;
        let Event::KernelModule(e) = kernel_module(&event, None, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.action, KernelModuleAction::LoadFd);
        assert_eq!(e.name, None);
        assert_eq!(e.fd, Some(5));
        assert_eq!(e.path, None);
        assert_eq!(e.image_len, None);
    }

    #[test]
    fn kernel_module_load_fd_carries_the_resolved_path() {
        let mut event = wire_kernel_module(b"");
        event.action = 1;
        event.fd = 5;
        let path = "/usr/lib/modules/6.12.0/kernel/drivers/net/dummy.ko.xz";
        let Event::KernelModule(e) = kernel_module(&event, Some(path.into()), 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.path.as_deref(), Some(path));
    }

    #[test]
    fn kernel_module_path_only_applies_to_load_fd() {
        // A path from the caller is ignored for init_module/delete_module,
        // which have no fd to resolve.
        let event = wire_kernel_module(b"evil_rootkit");
        let Event::KernelModule(e) = kernel_module(&event, Some("/x.ko".into()), 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.path, None);
    }

    #[test]
    fn prctl_carries_the_option_and_the_full_64_bit_argument() {
        // A capability number or a SECBIT_* mask fits 32 bits, but the syscall
        // argument is an `unsigned long`: nothing may narrow it on the way.
        let event = wire::PrctlEvent {
            meta: wire_meta(b"sandbox_init"),
            option: schema::PR_SET_SECUREBITS,
            arg: 0x1_0000_0003,
        };
        let Event::Prctl(e) = prctl(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.option, schema::PR_SET_SECUREBITS);
        assert_eq!(e.arg, 0x1_0000_0003);
        assert_eq!(e.meta.comm, "sandbox_init");
    }

    #[test]
    fn bpf_operation_carries_the_raw_cmd() {
        let event = wire::BpfEvent {
            meta: wire_meta(b"evil_loader"),
            cmd: 5, // BPF_PROG_LOAD
        };
        let Event::BpfOperation(e) = bpf_operation(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.cmd, 5);
    }

    #[test]
    fn identity_change_setuid_has_only_real() {
        let event = wire::IdentityChangeEvent {
            meta: wire_meta(b"su"),
            kind: 0,
            real: 1000,
            effective: 0,
            saved: 0,
        };
        let Event::IdentityChange(e) = identity_change(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.kind, IdentityChangeKind::SetUid);
        assert_eq!(e.real, 1000);
        assert_eq!(e.effective, None);
        assert_eq!(e.saved, None);
    }

    #[test]
    fn identity_change_setresuid_carries_all_three() {
        let event = wire::IdentityChangeEvent {
            meta: wire_meta(b"su"),
            kind: 2,
            real: 1000,
            effective: 1000,
            saved: 0,
        };
        let Event::IdentityChange(e) = identity_change(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.kind, IdentityChangeKind::SetResUid);
        assert_eq!(e.real, 1000);
        assert_eq!(e.effective, Some(1000));
        assert_eq!(e.saved, Some(0));
    }

    #[test]
    fn identity_change_setfsgid_has_only_real() {
        let event = wire::IdentityChangeEvent {
            meta: wire_meta(b"su"),
            kind: 5,
            real: 1000,
            effective: 0,
            saved: 0,
        };
        let Event::IdentityChange(e) = identity_change(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.kind, IdentityChangeKind::SetFsGid);
        assert_eq!(e.effective, None);
        assert_eq!(e.saved, None);
    }

    #[test]
    fn cap_set_carries_the_full_64_bit_sets() {
        // CAP_SYS_ADMIN (21, low word) and CAP_BPF (39, high word, #457).
        let caps = 1 << 21 | 1 << 39;
        let event = wire::CapSetEvent {
            meta: wire_meta(b"evil"),
            target_pid: 0,
            effective: caps,
            permitted: caps,
            inheritable: 0,
        };
        let Event::CapSet(e) = cap_set(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.target_pid, 0);
        assert_eq!(e.effective, caps);
        assert_eq!(e.permitted, caps);
        assert_eq!(e.inheritable, 0);
    }

    #[test]
    fn namespace_setns_carries_the_fd() {
        let event = wire::NamespaceEvent {
            meta: wire_meta(b"nsenter"),
            syscall: 0,
            fd: 3,
            flags: 0x4000_0000,
        };
        let Event::Namespace(e) = namespace(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.syscall, NamespaceSyscall::SetNs);
        assert_eq!(e.fd, Some(3));
        assert_eq!(e.flags, 0x4000_0000);
    }

    #[test]
    fn namespace_unshare_has_no_fd() {
        let event = wire::NamespaceEvent {
            meta: wire_meta(b"unshare"),
            syscall: 1,
            fd: -1,
            flags: 0x0002_0000,
        };
        let Event::Namespace(e) = namespace(&event, 0, None) else {
            panic!("wrong variant")
        };
        assert_eq!(e.syscall, NamespaceSyscall::Unshare);
        assert_eq!(e.fd, None);
        assert_eq!(e.flags, 0x0002_0000);
    }
}
