#![no_std]
//! # sensor-linux-wire
//!
//! The ring-buffer ABI between the eBPF probes (`../ebpf`, `bpfel-unknown-none`) and
//! the userspace loader (`../userspace`): fixed-size `repr(C)` structs written by the
//! kernel side and read back with `read_unaligned` on the user side. Both crates must
//! be built from the same revision — this is an internal ABI, not a stable format.
//!
//! These types are deliberately NOT the agent's event model: the loader normalizes
//! them into `schema` types. The fixed limits below are wire/kernel constraints (the
//! eBPF stack is 512 bytes and events are built in place on it), not product limits —
//! truncation at these bounds is a sensor property reported by conformance.
//! `ExecEvent` is built in a `PerCpuArray` because `image` alone already exceeds the
//! stack budget.

// The "user" feature (userspace loader + uprobes sensor) brings std in for the
// shared decode helpers at the bottom; the eBPF build stays pure no_std.
#[cfg(feature = "user")]
extern crate std;

mod layout;
mod lineage;
mod path_filter;
pub use lineage::{ForkedProcess, TaskIds, exited_process, forked_process};
pub use path_filter::{SINGLE_NAME_MAX, is_filtered_path, is_single_name_read};

/// Packs the handler tag and syscall number for a pending raw `sys_exit` event.
/// The syscall number is kept with the tag so a later exit from another syscall
/// in the same thread cannot consume stale state.
#[inline(always)]
#[must_use]
pub const fn encode_pending_syscall_exit(action: u32, syscall_nr: u32) -> u64 {
    ((syscall_nr as u64) << 32) | action as u64
}

/// Returns the pending handler only when the exiting syscall matches its entry.
#[inline(always)]
#[must_use]
pub const fn matching_pending_syscall_exit(
    packed: Option<u64>,
    exiting_syscall_nr: Option<u32>,
) -> Option<u32> {
    match (packed, exiting_syscall_nr) {
        (Some(value), Some(syscall_nr)) if (value >> 32) as u32 == syscall_nr => Some(value as u32),
        _ => None,
    }
}

/// Converts a signed syscall number from architectures that use a negative
/// sentinel (arm64's `NO_SYSCALL`) into the non-negative syscall-id domain.
#[inline(always)]
#[must_use]
pub const fn syscall_nr_from_i32(syscall_nr: i32) -> Option<u32> {
    if syscall_nr < 0 {
        None
    } else {
        Some(syscall_nr as u32)
    }
}

/// Bumped on every layout-affecting change to the structs below. Not a wire header
/// (ring-buffer items carry none) — a build-time tripwire: the userspace loader
/// `const _`-asserts the value it was compiled against, so an ebpf/userspace version
/// skew fails the build instead of misreading bytes at runtime.
///
/// - v1: initial exec/open/connect structs.
/// - v2: `ExecEvent` gains `image`/`image_len` (authoritative image path from the
///   tracepoint, issue #111) and `pcomm` (parent name from the fork-lineage map,
///   issue #53). `cmdline` is unchanged (`mm->arg_*` blob).
/// - v3: `ExecEvent` drops `cmdline`/`cmdline_len` — argv is read from
///   `/proc/<pid>/cmdline` by the userspace loader (issue #152), so the probe no
///   longer touches a `task_struct`/`mm_struct` frozen offset at all.
/// - v4: `EventMeta` gains `cgroup_id` (`bpf_get_current_cgroup_id()`, captured at
///   probe time, issue #204) — closes the drain-time `/proc` exit race for
///   container attribution: the userspace loader resolves it against cgroupfs
///   instead of `/proc/<pid>/cgroup`, which no longer needs the pid to still exist.
/// - v5: `TlsCaptureEvent` and `ReadlineInputEvent` added for uprobes (issue #90).
///   TLS capture budgeted at 256 bytes (first N bytes of plaintext), readline at
///   512 bytes (full interactive command line).
/// - v6: `FileWriteEvent`, `FileDeleteEvent`, `FileRenameEvent` added (issue #262).
///   `FileWriteEvent` carries no path — `write(2)`/`pwrite64(2)` take a file
///   descriptor, not a path, and this codebase resolves no `fd`→path mapping
///   (kernel-side `d_path`/`bpf_d_path` nor a userspace `/proc/<pid>/fd/<n>`
///   lookup); it is a volume/frequency signal (burst-write detection), not a
///   per-write path trail. `FileDeleteEvent`/`FileRenameEvent` read real path
///   arguments straight off the syscall, same as `FileOpenEvent`.
/// - v7: `SocketBindEvent` added (issue #263) — `bind(2)` only. Same
///   family-filtered (`AF_INET`/`AF_INET6`) sockaddr read as `ConnectEvent`;
///   `listen(2)` (no address, just `fd`+`backlog`) and `accept(2)`/`accept4(2)`
///   (needs a `sys_exit` probe to read the kernel-filled peer address — a new
///   probe shape this crate doesn't have yet) are deliberately deferred.
/// - v8: `FileChmodEvent`/`FileChownEvent` added (issue #262 Phase 2) —
///   `chmod(2)`/`fchmodat(2)` and `chown(2)`/`lchown(2)`/`fchownat(2)`. All five
///   read a real path argument, unlike `FileWriteEvent`. `fchmod(2)`/`fchown(2)`
///   (fd-only, no path) are deferred the same way `write(2)`'s fd-only shape was
///   handled: a future addition, not a silent gap.
/// - v9: `UdpSendEvent` added (issue #263 Phase 2) — `sendto(2)` only, same
///   family-filtered sockaddr read as `ConnectEvent`/`SocketBindEvent`, plus the
///   caller's requested payload size. `recvfrom(2)` is deliberately NOT captured:
///   its source-address output parameter is only populated by the kernel after the
///   syscall returns, the same `sys_exit_*` probe shape `accept`/`accept4` need and
///   this crate doesn't have yet. `send(2)` (no destination arg) is also not
///   captured — glibc issues it as `sendto(fd, buf, len, flags, NULL, 0)`, which
///   this probe's null-address check already skips, same as `connect`/`bind`.
/// - v10: `SocketListenEvent` added (issue #263 Phase 2) — `listen(2)`. `listen(2)`'s
///   own args are just `fd`+`backlog`, no address, so the probe correlates against
///   an in-kernel `(pid, fd) -> address` map populated by `sys_enter_bind` (internal
///   to the ebpf crate, not part of this wire ABI). No matching `bind()` observed —
///   probe attached after it happened, or the kernel's implicit ephemeral-port bind
///   at `listen()` time — leaves `addr_resolved: false` and the address fields
///   zeroed, rather than silently dropping the event. `accept(2)`/`accept4(2)`
///   remain deferred (still need the `sys_exit` probe shape).
/// - v11: `SocketAcceptEvent` added (issue #263 Phase 2) — `accept(2)`/`accept4(2)`.
///   First use of the paired `sys_enter_*`/`sys_exit_*` probe shape in this crate:
///   the peer address is only populated by the kernel once the syscall returns, so
///   `sys_enter_accept{,4}` stashes the caller's `(fd, addr_ptr)` in an in-kernel
///   map keyed by `pid_tgid` (internal to the ebpf crate, not part of this wire
///   ABI — same pattern as `sensor-linux-uprobes`' `SSL_READ_ARGS`), and
///   `sys_exit_accept{,4}` reads the return value (the new fd, or a negative errno)
///   and, on success, the now-populated sockaddr from the stashed pointer. Only
///   emitted on success — a failed `accept()` has no peer to report.
/// - v12: `FileSetxattrEvent`/`FileRemovexattrEvent` added (issue #262 Phase 3) —
///   `setxattr(2)`/`removexattr(2)` only (the `l`/`f` fd/symlink-only variants are
///   deferred, same posture as `chmod`/`chown`'s fd-only siblings). Captures the
///   xattr `name` (e.g. `security.capability` — the Linux file-capability grant
///   `setcap` writes, functionally the "+s" of extended attributes) but not
///   `value`: the namespace+attribute name is what most detections need, and
///   `value` is an arbitrary-length secondary read this slice does not add.
/// - v13: `MountEvent`/`SignalEvent` added (issue #362), `KernelModuleEvent` and
///   `BpfEvent` added (issue #264). `MountEvent` covers `mount(2)`/`umount2(2)`
///   (`move_mount(2)` deferred, same "known gap, not silently dropped" treatment
///   as `fchmod`/`fchown`'s fd-only variants). `umount2(2)`'s actual kernel
///   tracepoint is `syscalls:sys_enter_umount`, not `sys_enter_umount2`: glibc's
///   `umount2(2)` libc wrapper maps to a kernel syscall the kernel itself
///   (`fs/namespace.c`) names plain `umount`, confirmed live on the lab 2026-09-23
///   after the assumed `sys_enter_umount2` turned out not to exist. `fs_type` gets
///   its own small `MAX_FS_TYPE_LEN` budget — filesystem type names (`ext4`,
///   `overlay`, `tmpfs`, ...) never approach `MAX_PATH_LEN`. `SignalEvent` covers
///   `kill(2)`/`tgkill(2)`, filtered at the probe via `SIGNAL_WATCH_PID` (internal
///   to the ebpf crate, not part of this wire ABI) to targets that are the agent's
///   own pid — the "tamper subset, never the firehose" filter `SignalToEsClient`
///   uses on macOS (its ES-client gate), scoped down to just self-protection for
///   v1 (watchdog/other registered security processes are a documented future
///   extension, not implemented here). `tkill(2)` is deferred: it takes a thread
///   id, not a thread-group id, and has no field comparable to the whole-process
///   pid this filter watches for. `KernelModuleEvent` covers kernel module
///   load/unload (`init_module(2)`/`finit_module(2)`/`delete_module(2)`) —
///   `KernelModuleEvent::name` is only populated for `delete_module(2)`, the only
///   one of the three that receives a module name as a real syscall argument;
///   `init_module`/`finit_module` load a raw ELF image whose module name lives
///   inside the blob itself, not decoded here (same "sensor reports the syscall
///   boundary, not the payload" posture as `FileWriteEvent`'s no-path stance).
///   `BpfEvent` covers the eBPF program/map lifecycle (`bpf(2)`), filtered
///   in-kernel to `BPF_MAP_CREATE`, `BPF_PROG_LOAD`, and `BPF_PROG_ATTACH` only —
///   every other `bpf(2)` command (map lookups/updates, the overwhelming majority
///   of real traffic, including this agent's own sensor loading its probes) never
///   reaches the ring buffer, the same "never the firehose" discipline as
///   `SIGNAL_WATCH_PID` filtering.
///   Originally claimed as v12 while this branch was open; renumbered to v13
///   once `#262` Phase 3's xattr telemetry took v12 on `main` first (same
///   coordination note as `SCHEMA_VERSION`'s v13/v19/v20 history).
/// - v14: `PtraceEvent`, `ProcessVmReadEvent`, `ProcessVmWriteEvent`,
///   `MemfdCreateEvent` added (issue #265) — process injection/debugging
///   telemetry: `ptrace(2)` (every request, unfiltered — the request code itself
///   is the signal), `process_vm_readv(2)`/`process_vm_writev(2)` (cross-process
///   memory access without ptrace's attach/stop dance), `memfd_create(2)`
///   (anonymous-fd fileless-execution primitive). The two `process_vm_*` events
///   carry each iovec array's element count plus the first remote-iovec entry's
///   `iov_len` (a size signal, not a full scatter-gather resolution) — same
///   "requested size, not full path/content" tradeoff `FileWriteEvent` and
///   `UdpSendEvent::size` already make.
/// - v15: `IdentityChangeEvent`, `CapSetEvent`, and `NamespaceEvent` added
///   (issue #266) — privilege escalation, capability abuse, and container
///   escape via namespace manipulation. `IdentityChangeEvent` covers
///   `setuid(2)`/`setgid(2)`/`setresuid(2)`/`setresgid(2)`/`setfsuid(2)`/
///   `setfsgid(2)` with a `kind` discriminant (same shape as `MountEvent`'s
///   `mounted` bool and `#264`'s `KernelModuleEvent::action` — one event
///   family, several closely related syscalls). `CapSetEvent` decodes only
///   the low 32 capability bits (`__user_cap_data_struct[0]`) of
///   `capset(2)`'s requested effective/permitted/inheritable sets — every
///   capability an attacker plausibly cares about (`CAP_SYS_ADMIN`=21,
///   `CAP_SETUID`=7, `CAP_NET_ADMIN`=12, ...) is below bit 32; the high word
///   (`__user_cap_data_struct[1]`, capabilities 32+: `CAP_BPF`,
///   `CAP_PERFMON`, `CAP_CHECKPOINT_RESTORE`) is not read. `NamespaceEvent`
///   covers `setns(2)` (the actual container-escape primitive — joining a
///   host namespace from inside a container) and `unshare(2)` with a
///   `syscall` discriminant. `prctl(PR_SET_SECUREBITS)`/`prctl(PR_CAPBSET_DROP)`
///   (also listed on #266) are deliberately deferred: both are one `option`
///   value out of `prctl(2)`'s dozens, needing a filtered `sys_enter_prctl`
///   probe shaped like the `sys_enter_bpf` cmd filter (#264) — a future
///   addition, not silently dropped.
/// - v16: `GetAddrInfoEvent` added (issue #267 Phase 1) — a uprobe/uretprobe
///   pair on glibc's `getaddrinfo(3)`, the DNS-based C2/tunneling/
///   exfiltration visibility this crate had none of. Entry stashes the
///   query-name pointer and the caller's `struct addrinfo **res` output-
///   parameter pointer (`GETADDRINFO_ARGS`, internal to the ebpf crate, same
///   pid_tgid-keyed correlation-map shape as `SSL_READ_ARGS`); exit reads the
///   return code and, on success, dereferences `*res` and decodes only the
///   *first* `addrinfo` entry's family + address — a real query commonly
///   returns several (one per A/AAAA record, sometimes both), and walking
///   the whole linked list is deferred, same "first element only" tradeoff
///   as `#265`'s `ProcessVmReadEvent::remote_iov_len`. Emitted on failure
///   too (`status != 0`, no address fields) — a resolution failure is itself
///   a signal (DGA malware generates many). musl's internal resolver,
///   systemd-resolved's D-Bus path, and raw UDP/TCP port-53 capture (DoH/DoT
///   blind spots either way) are `#267`'s Phase 2, not implemented here.
///   Originally claimed as v12 while this branch was open; renumbered to v13
///   once `#262` Phase 3's xattr telemetry took v12, then to v14 once #362 and
///   #264 took v13 on `main`, then to v16 once #265 and #266 took v14/v15
///   (same coordination note as `SCHEMA_VERSION`).
/// - v17: `CapSetEvent`'s `effective`/`permitted`/`inheritable` widen from
///   `u32` to `u64` (issue #457). The probe now also reads
///   `__user_cap_data_struct[1]`, the high word v15 skipped: capabilities 32+
///   (`CAP_PERFMON`=38, `CAP_BPF`=39, `CAP_CHECKPOINT_RESTORE`=40) are what
///   loading eBPF without full `CAP_SYS_ADMIN` takes, so the v15 "low word is
///   enough" call no longer holds. The high word is read only when
///   `cap_user_header_t.version` is not `_LINUX_CAPABILITY_VERSION_1`, whose
///   data array has a single element.
/// - v18: `MemfdCreateEvent` gains `fd: i32`, the descriptor `memfd_create(2)`
///   returned (issue #510). That value only exists at `sys_exit_memfd_create`,
///   so the probe is now an enter/exit pair like accept/accept4: the enter side
///   builds the whole event (name and flags are user-memory arguments, read
///   before the call) and stashes it in `MEMFD_ARGS` keyed by `pid_tgid`; the
///   exit side fills `fd` and emits. A failed call (`ret < 0`) emits nothing, so
///   `fd` is always `>= 0`. `sys_exit_memfd_create` joins the attach list.
/// - v19: `PrctlEvent` added (issue #457, from #266). `syscalls:sys_enter_prctl`
///   filtered in-kernel to `option == PR_SET_SECUREBITS` (28) or
///   `PR_CAPBSET_DROP` (24), the shape of the `sys_enter_bpf` cmd filter (#264):
///   `prctl(2)` has dozens of options and some are very hot (`PR_SET_NAME` runs
///   on every thread rename), so every other option returns before touching a
///   ring buffer. Carries the raw `option` and `arg2` (the `SECBIT_*` mask, or
///   the capability number). New ring buffer `PRCTL_EVENTS`; the probe joins the
///   attach list.
/// - v20: `EventMeta` gains `process_generation: u64` and `LineageEntry` gains the
///   `generation` it is copied from (issue #519). `PROC_LINEAGE` is written at
///   `sched_process_fork`, so a recycled pid necessarily goes through a new fork:
///   stamping the entry there (`bpf_ktime_get_ns()`) gives each incarnation of a
///   pid its own value, and every probe copies it into `meta` next to `ppid`
///   (`fill_lineage`). A process that predates the agent is primed from
///   `/proc/<pid>/stat` `starttime` with the top bit set, which keeps the two
///   sources apart (`bpf_ktime_get_ns()` never sets bit 63). `0` means no stamp
///   (a `PROC_LINEAGE` miss), never a real generation. `LineageEntry` gets an
///   explicit `reserved: u32` so the new `u64` leaves no implicit padding for the
///   `aya::Pod` impl to hide. Both structs also carry `parent_generation`, the
///   parent's stamp as the fork recorded it, so a lookup keyed on `ppid` can tell a
///   recycled parent too.
/// - v21: `FileRenameEvent` gains `old_dfd`/`new_dfd`, the directory fds the rename
///   was relative to (issue #515). `rename(2)` has none and reports `AT_FDCWD`
///   (-100); `renameat(2)`/`renameat2(2)` pass theirs. The paths stay the raw
///   caller-supplied strings; the userspace normalizer resolves a relative one
///   against the fd (`/proc/<pid>/fd/<n>`, or `/proc/<pid>/cwd` for `AT_FDCWD`).
///   `reserved` is explicit so the two `i32`s leave no implicit padding for the
///   `aya::Pod` impl to hide.
/// - v22: `UdpRecvEvent` added (issue #263) — `recvfrom(2)`. Uses the paired
///   `sys_enter_recvfrom`/`sys_exit_recvfrom` probe shape from `accept`: the
///   sender's address is only written by the kernel on return, so the entry probe
///   stashes the caller's `addr` pointer per `pid_tgid` (internal to the ebpf crate).
///   `size` is the return value (bytes actually received). `recv(2)` is not
///   captured: glibc issues it as `recvfrom(..., NULL, NULL)`, which the probe skips.
/// - v23: `SocketCreateEvent` added (issue #263) — `socket(2)`, for context rather
///   than an address: `domain`/`type`/`protocol` are the caller's own arguments
///   (already available at `sys_enter`, unlike `bind`/`connect`'s sockaddr), but the
///   resulting fd only exists once the call returns, so this still uses the paired
///   `sys_enter_socket`/`sys_exit_socket` shape — the entry probe stashes the three
///   caller arguments per `pid_tgid` (internal to the ebpf crate), and the exit probe
///   reads them back together with the fd. Only emitted on success (`fd >= 0`); no
///   address filtering happens here (unlike `connect`/`bind`, `socket(2)` isn't
///   necessarily `AF_INET`/`AF_INET6` — `AF_PACKET`/`AF_NETLINK`/raw sockets are
///   exactly the kind of creation this event exists to surface).
/// - v24: `ExecEvent` gains `grandparent_pid`, `parent_execd` and `grandparent_generation`
///   (issue #784), and `LineageEntry`'s `reserved` becomes `execd`. A process that forked
///   and never exec'd (a subshell) runs its forker's image, so the exec probe reports the
///   parent's own parent and that stamp, taken from the parent's `PROC_LINEAGE` entry only
///   when the entry's `generation` equals the child's `parent_generation` (a reused parent
///   pid must not lend its new forker). `execd` is set by the exec probe on the process's
///   own entry and copied to `parent_execd`, so userspace can tell a parent that never
///   exec'd from one that did and whose image the cache lost. Both layouts are unchanged
///   in size: `parent_execd` and `execd` take the place of explicit padding.
/// - v25: `GetAddrInfoEvent` carries up to [`MAX_DNS_ANSWERS`] results from a
///   bounded glibc `addrinfo.ai_next` walk and marks a result truncated when a
///   ninth list entry exists.
/// - v26: `DnsUdpQueryEvent` added (#458 part 3): the first 272 bytes of a DNS query sent to port
///   53, from `sendto(2)` with an address and from `write(2)`/`sendto(2)` on a socket connected
///   to port 53. The question is parsed in userspace and reported as `schema::DnsQueryEvent`
///   (query and type only, no answer: the response is not captured). No existing struct changed.
/// - v27: `FileSetTimeEvent` added (#1036, sensor #1044): an explicit timestamp request seen by the
///   BPF-LSM `inode_setattr` hook (`ia_valid` carrying `ATTR_ATIME_SET`/`ATTR_MTIME_SET`, i.e. a
///   time the caller chose, not the kernel's own "now" update). Carries the raw `timespec64`
///   (seconds and nanoseconds, so the probe does no arithmetic); userspace normalises it to
///   `schema::FileSetTimeEvent`. No existing struct changed.
/// - v28: the exec record is variable-length (<https://github.com/synthaea-lab/agent/issues/48>).
///   `ExecEvent` gains `argv_total`,
///   `argv_head_len` and `argv_tail_len`, and the record carries that many bytes of the argument
///   block after the fixed part: the head window, then the tail window. Exec-time, so a process
///   that exits before the drain or rewrites its argv region afterwards keeps the argv it was
///   started with. Read with [`parse_exec_record`], never with a bare `read_unaligned`.
/// - v29: the exec record's argv windows grow from 1 KiB (768 + 256) to 4 KiB (3072 + 1024).
///   The lab showed ordinary programs over 1 KiB (`collect2` and `ld` on every link), each
///   raising the "command line not captured whole" alert; no command line in the samples the
///   windows were sized on exceeded 4 KiB. No field changed, only the bounds of the lengths.
/// - v32: the exec probe scans the environment at exec (<https://github.com/synthaea-lab/agent/issues/465>,
///   #363): `ExecEvent` gains `env_count`, `env_flags`, `env_trunc` and `env_ids`, and the record
///   carries the allowlisted variables ([`ENV_SECURITY_NAMES`]) as `NAME=value` entries right after
///   the argv bytes, one [`ENV_SLOT_BYTES`] slot each. Before this, the security-relevant variables were read
///   from `/proc/<pid>/environ` when the event was drained, so a short-lived process
///   (`LD_PRELOAD=... /bin/true`) had already exited and its `LD_PRELOAD` was never seen. The probe
///   walks the whole block entry by entry and keeps only the allowlisted pairs: nothing else of the
///   environment crosses the ring, and a long environment hides nothing from the scan.
/// - v30: `FileOpenEvent` gains `dfd` and an explicit `reserved`, as v21 did for renames: the
///   directory fd the path is relative to (`openat`'s first argument, `AT_FDCWD` for `open`).
///   A write to `cron.d/x` after `cd /etc && cd cron.d` reached the rules as the bare `x`, and
///   no path-prefix rule matched it. The path stays the raw caller-supplied string; the
///   userspace normalizer resolves a relative one against `/proc/<pid>/cwd` or
///   `/proc/<pid>/fd/<dfd>`, and keeps the raw path when that cannot be read.
/// - v31: `FileOpenEvent::reserved` becomes `cwd`, and the probe fills the second half of `path`
///   with the caller's working directory for a relative path opened with `AT_FDCWD`. v30
///   resolved it from `/proc/<pid>/cwd` when the event was normalized, which races the process:
///   a shell that wrote `cron.d/x` and then ran `cd /` had its path joined to `/`, a wrong
///   absolute path that no rule matched, and the open was lost (agent#443 thread: T1053.003 in 6
///   runs of 10 on Debian 12, 0 of 5 on Rocky 9.7). The size is unchanged: the ring that holds
///   the events was sized on it, and a relative path is almost always short. When `cwd` is zero
///   nothing changed and v30's rule applies.
/// - v33: `RlimitEvent` added (<https://github.com/synthaea-lab/agent/issues/529>).
///   `syscalls:sys_enter_prlimit64`, routed by `raw_sys_enter` ([`DISPATCH_PRLIMIT64`]), filtered in-kernel
///   to a `RLIMIT_CPU` or `RLIMIT_AS` limit **set** (non-null `new_rlim`) on another process
///   whose tgid is in `SIGNAL_WATCH_TOOLS`. Before this, only the exec of the `prlimit` binary
///   was read, so a renamed copy or a direct call was not seen. New ring buffer `RLIMIT_EVENTS`
///   and drop slot [`ring::RLIMIT`].
/// - v34: `FileRenameEvent::reserved` becomes `flags`, the `renameat2(2)` flags (zero for
///   `rename(2)` and `renameat(2)`, which take none). The slot, its size and its offset are
///   unchanged and a probe that does not fill it still writes zero, so a v33 reader sees no
///   difference. `RENAME_EXCHANGE` ([`RENAME_EXCHANGE`]) swaps the two paths atomically: the
///   content that was at `old_path` is now at `new_path` **and the other way round**. Reading
///   such an event as a plain rename shows one move and hides the other, so a file staged in
///   `/tmp` could be swapped over `/etc/cron.d/x` or a binary without the second path ever
///   being seen as a destination. Also adds the link family: `FileLinkEvent` (`symlink(2)`,
///   `symlinkat(2)`, `link(2)`, `linkat(2)`) with its ring buffer `FILE_LINK_EVENTS`, drop slot
///   [`ring::FILE_LINK`], handled by a program of its own ([`DISPATCH_SYMLINK`] to
///   [`DISPATCH_LINKAT`]) filtered on the new name. A symlink under `/tmp` pointing at
///   `/etc/shadow` is the way around a rule that reads the path a process opened, since an
///   `open` of the link reports the link's name and never the target. The same version also
///   routes `pwrite64(2)`, `writev(2)`, `pwritev(2)` and `pwritev2(2)` into the existing
///   [`FileWriteEvent`] and its ring ([`DISPATCH_PWRITE64`] to [`DISPATCH_PWRITEV2`]): the record
///   is unchanged, only more syscalls fill it, so a ransomware that writes with them no longer
///   leaves the write-volume signal empty.
pub const WIRE_VERSION: u32 = 34;

/// Size of a kernel `comm` buffer (`TASK_COMM_LEN`): 15 bytes of process name plus the NUL.
pub const TASK_COMM_LEN: usize = 16;

/// Entries of the eBPF map `SIGNAL_WATCH_TOOLS` (#1103): the tgids of the processes of the listed
/// security units. The userspace loader checks at compile time that it holds every listed unit at
/// its per-unit process cap, with headroom for processes kept after they left their cgroup and for
/// removals that failed.
pub const SIGNAL_WATCH_TOOLS_ENTRIES: u32 = 8192;

/// Slots of the eBPF map `RING_DROPS` (#304): one per-CPU `u64` per ring buffer, counting the
/// events its probes could not output because the ring was full. A probe bumps its ring's slot
/// instead of logging each drop (a full ring is the moment the sensor is overloaded, and a log
/// line per lost event was 11.5 M lines in 20 minutes on a 2-vCPU host); userspace sums the CPUs
/// on a timer and logs one line per ring that lost events. Both sides are built from this table,
/// so a slot means the same ring on each; the map is not pinned, so adding a ring needs no
/// `WIRE_VERSION` bump.
pub mod ring {
    /// Slot of `EXEC_EVENTS`.
    pub const EXEC: u32 = 0;
    /// Slot of `FILE_OPEN_EVENTS`.
    pub const FILE_OPEN: u32 = 1;
    /// Slot of `FILE_WRITE_EVENTS`.
    pub const FILE_WRITE: u32 = 2;
    /// Slot of `FILE_DELETE_EVENTS`.
    pub const FILE_DELETE: u32 = 3;
    /// Slot of `FILE_RENAME_EVENTS`.
    pub const FILE_RENAME: u32 = 4;
    /// Slot of `FILE_CHMOD_EVENTS`.
    pub const FILE_CHMOD: u32 = 5;
    /// Slot of `FILE_CHOWN_EVENTS`.
    pub const FILE_CHOWN: u32 = 6;
    /// Slot of `FILE_SETXATTR_EVENTS`.
    pub const FILE_SETXATTR: u32 = 7;
    /// Slot of `FILE_REMOVEXATTR_EVENTS`.
    pub const FILE_REMOVEXATTR: u32 = 8;
    /// Slot of `FILE_SET_TIME_EVENTS`.
    pub const FILE_SET_TIME: u32 = 9;
    /// Slot of `CONNECT_EVENTS`.
    pub const CONNECT: u32 = 10;
    /// Slot of `SOCKET_BIND_EVENTS`.
    pub const SOCKET_BIND: u32 = 11;
    /// Slot of `SOCKET_LISTEN_EVENTS`.
    pub const SOCKET_LISTEN: u32 = 12;
    /// Slot of `SOCKET_ACCEPT_EVENTS`.
    pub const SOCKET_ACCEPT: u32 = 13;
    /// Slot of `SOCKET_CREATE_EVENTS`.
    pub const SOCKET_CREATE: u32 = 14;
    /// Slot of `UDP_SEND_EVENTS`.
    pub const UDP_SEND: u32 = 15;
    /// Slot of `UDP_RECV_EVENTS`.
    pub const UDP_RECV: u32 = 16;
    /// Slot of `DNS_UDP_EVENTS`.
    pub const DNS_UDP: u32 = 17;
    /// Slot of `DNS_QUERY_EVENTS`.
    pub const DNS_QUERY: u32 = 18;
    /// Slot of `TLS_CAPTURE_EVENTS`.
    pub const TLS_CAPTURE: u32 = 19;
    /// Slot of `READLINE_EVENTS`.
    pub const READLINE: u32 = 20;
    /// Slot of `MOUNT_EVENTS`.
    pub const MOUNT: u32 = 21;
    /// Slot of `SIGNAL_EVENTS`.
    pub const SIGNAL: u32 = 22;
    /// Slot of `KERNEL_MODULE_EVENTS`.
    pub const KERNEL_MODULE: u32 = 23;
    /// Slot of `BPF_EVENTS`.
    pub const BPF: u32 = 24;
    /// Slot of `PRCTL_EVENTS`.
    pub const PRCTL: u32 = 25;
    /// Slot of `PTRACE_EVENTS`.
    pub const PTRACE: u32 = 26;
    /// Slot of `PROCESS_VM_READ_EVENTS`.
    pub const PROCESS_VM_READ: u32 = 27;
    /// Slot of `PROCESS_VM_WRITE_EVENTS`.
    pub const PROCESS_VM_WRITE: u32 = 28;
    /// Slot of `MEMFD_CREATE_EVENTS`.
    pub const MEMFD_CREATE: u32 = 29;
    /// Slot of `IDENTITY_CHANGE_EVENTS`.
    pub const IDENTITY_CHANGE: u32 = 30;
    /// Slot of `CAPSET_EVENTS`.
    pub const CAPSET: u32 = 31;
    /// Slot of `NAMESPACE_EVENTS`.
    pub const NAMESPACE: u32 = 32;
    /// Slot of `RLIMIT_EVENTS`.
    pub const RLIMIT: u32 = 33;
    /// Slot of `FILE_LINK_EVENTS`.
    pub const FILE_LINK: u32 = 34;

    /// Entries of `RING_DROPS`.
    pub const COUNT: u32 = 35;

    /// The ring of each slot, as userspace names it in the drop summary; index = slot.
    pub const NAMES: [&str; COUNT as usize] = [
        "exec",
        "file_open",
        "file_write",
        "file_delete",
        "file_rename",
        "file_chmod",
        "file_chown",
        "file_setxattr",
        "file_removexattr",
        "file_set_time",
        "connect",
        "socket_bind",
        "socket_listen",
        "socket_accept",
        "socket_create",
        "udp_send",
        "udp_recv",
        "dns_udp",
        "dns_query",
        "tls_capture",
        "readline",
        "mount",
        "signal",
        "kernel_module",
        "bpf",
        "prctl",
        "ptrace",
        "process_vm_read",
        "process_vm_write",
        "memfd_create",
        "identity_change",
        "capset",
        "namespace",
        "rlimit",
        "file_link",
    ];

    /// The slots whose total grew past `seen`, with the growth and the new total; `seen` takes the
    /// new totals. A total below `seen` (it cannot shrink while the object is loaded) is taken as
    /// the new baseline without a report. Shared by the primary sensor and the uprobe sensor, which
    /// each read the `RING_DROPS` of their own loaded object (#89).
    #[cfg(feature = "user")]
    #[must_use]
    pub fn grown(seen: &mut [u64], totals: &[u64]) -> std::vec::Vec<(usize, u64, u64)> {
        let mut out = std::vec::Vec::new();
        for (slot, (last, &total)) in seen.iter_mut().zip(totals).enumerate() {
            if total > *last {
                out.push((slot, total - *last, total));
            }
            *last = total;
        }
        out
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[cfg(feature = "user")]
        #[test]
        fn a_ring_is_reported_once_per_growth_with_the_events_lost_since_the_last_report() {
            let mut seen = [0u64; 3];
            assert_eq!(grown(&mut seen, &[0, 5, 0]), std::vec![(1, 5, 5)]);
            assert_eq!(grown(&mut seen, &[0, 5, 0]), std::vec![]);
            assert_eq!(
                grown(&mut seen, &[2, 9, 0]),
                std::vec![(0, 2, 2), (1, 4, 9)]
            );
            assert_eq!(seen, [2, 9, 0]);
        }

        #[cfg(feature = "user")]
        #[test]
        fn a_total_below_the_last_one_is_a_new_baseline_not_a_report() {
            let mut seen = [7u64];
            assert_eq!(grown(&mut seen, &[3]), std::vec![]);
            assert_eq!(grown(&mut seen, &[4]), std::vec![(0, 1, 4)]);
        }

        /// Each slot constant names its own ring: a reordered `NAMES` entry would report one
        /// ring's drops under another's name.
        #[test]
        fn each_ring_slot_is_named_after_its_ring() {
            let slots = [
                (EXEC, "exec"),
                (FILE_OPEN, "file_open"),
                (FILE_WRITE, "file_write"),
                (FILE_DELETE, "file_delete"),
                (FILE_RENAME, "file_rename"),
                (FILE_CHMOD, "file_chmod"),
                (FILE_CHOWN, "file_chown"),
                (FILE_SETXATTR, "file_setxattr"),
                (FILE_REMOVEXATTR, "file_removexattr"),
                (FILE_SET_TIME, "file_set_time"),
                (CONNECT, "connect"),
                (SOCKET_BIND, "socket_bind"),
                (SOCKET_LISTEN, "socket_listen"),
                (SOCKET_ACCEPT, "socket_accept"),
                (SOCKET_CREATE, "socket_create"),
                (UDP_SEND, "udp_send"),
                (UDP_RECV, "udp_recv"),
                (DNS_UDP, "dns_udp"),
                (DNS_QUERY, "dns_query"),
                (TLS_CAPTURE, "tls_capture"),
                (READLINE, "readline"),
                (MOUNT, "mount"),
                (SIGNAL, "signal"),
                (KERNEL_MODULE, "kernel_module"),
                (BPF, "bpf"),
                (PRCTL, "prctl"),
                (PTRACE, "ptrace"),
                (PROCESS_VM_READ, "process_vm_read"),
                (PROCESS_VM_WRITE, "process_vm_write"),
                (MEMFD_CREATE, "memfd_create"),
                (IDENTITY_CHANGE, "identity_change"),
                (CAPSET, "capset"),
                (NAMESPACE, "namespace"),
                (RLIMIT, "rlimit"),
                (FILE_LINK, "file_link"),
            ];
            assert_eq!(slots.len(), COUNT as usize);
            let mut seen = [false; COUNT as usize];
            for (slot, name) in slots {
                assert_eq!(NAMES[slot as usize], name);
                assert!(!seen[slot as usize], "slot {slot} used twice");
                seen[slot as usize] = true;
            }
        }
    }
}

/// Slots of the eBPF map `FILE_FILTER_PROGS` (#351): one tail-call target per file event kind.
/// A file handler of `raw_sys_enter` fills its event in its per-CPU scratch, then tail-calls the
/// kind's slot, whose program runs [`is_filtered_path`] and outputs the event. The path scan is
/// then verified once, in a small program, instead of once per verifier state that reaches each
/// handler inside `raw_sys_enter`. When a slot is empty the tail call falls through and the
/// handler outputs the event unfiltered: a missing slot costs volume, never visibility.
pub mod file_filter {
    /// Slot of `raw_file_open_filter`, for `open`/`openat`.
    pub const OPEN: u32 = 0;
    /// Slot of `raw_file_delete_filter`, for `unlink`/`unlinkat`.
    pub const DELETE: u32 = 1;
    /// Slot of `raw_file_rename_filter`, for `rename`/`renameat`/`renameat2` (both paths).
    pub const RENAME: u32 = 2;
    /// Slot of `raw_file_chmod_filter`, for `chmod`/`fchmodat`.
    pub const CHMOD: u32 = 3;
    /// Slot of `raw_file_chown_filter`, for `chown`/`lchown`/`fchownat`.
    pub const CHOWN: u32 = 4;
    /// Slot of `raw_file_setxattr_filter`.
    pub const SETXATTR: u32 = 5;
    /// Slot of `raw_file_removexattr_filter`.
    pub const REMOVEXATTR: u32 = 6;
    /// Number of slots, the size of `FILE_FILTER_PROGS`.
    pub const COUNT: u32 = 7;
}

/// Set in [`SignalEvent::signal`] by the `signal_generate` probe when the siginfo's `si_code` is
/// `SI_TIMER`, `SI_MESGQ` or `SI_ASYNCIO` (-2..=-4): codes the kernel sets from interrupt or
/// completion context, where `current` is a bystander. A process can also **forge** them with
/// `rt_sigqueueinfo` / `pidfd_send_signal`, so the event is kept and only its sender is marked
/// unreliable. Userspace strips the bit (`schema::SignalEvent::sender_unreliable`). Signal numbers
/// are 1..=64, far below it.
pub const SIGNAL_SENDER_UNRELIABLE: u32 = 0x8000_0000;
/// Capacity in bytes of every path buffer in the wire events; longer paths are truncated by the probe.
pub const MAX_PATH_LEN: usize = 256;
/// Bytes of the argument block (`mm->arg_start .. mm->arg_end`) the exec probe captures at most
///: the whole block when it fits, else [`ARGV_HEAD_BYTES`] from the start and
/// [`ARGV_TAIL_BYTES`] from the end.
pub const ARGV_WINDOW_BYTES: usize = 4096;
/// The tail window of a block over [`ARGV_WINDOW_BYTES`]: padding put in front of a payload at the
/// end of the block does not hide it.
pub const ARGV_TAIL_BYTES: usize = 1024;
/// The head window of a block over [`ARGV_WINDOW_BYTES`].
pub const ARGV_HEAD_BYTES: usize = ARGV_WINDOW_BYTES - ARGV_TAIL_BYTES;
/// Environment variables the exec probe keeps (`ExecEvent::env_security`, issue #363): the
/// dynamic-linker-hijack family. `LD_PRELOAD`/`LD_LIBRARY_PATH` force a chosen shared object or
/// search path onto every dynamically linked exec, `LD_AUDIT` is the quieter rt-audit-interface
/// sibling of `LD_PRELOAD`, `LD_DEBUG_OUTPUT` can write attacker-controlled content to an arbitrary
/// path through the linker's own debug tracing, and `GLIBC_TUNABLES` is the CVE-2023-4911
/// ("Looney Tunables") vector. An allowlist, never the whole environment: environments carry
/// secrets and multi-KB noise. The probe and userspace both read this table, so an
/// [`ExecEvent::env_ids`] entry is an index into it. Each `NAME=` must fit in 16 bytes (two
/// 64-bit words, which is how the probe compares it).
pub const ENV_SECURITY_NAMES: [&str; 5] = [
    "LD_PRELOAD",
    "LD_LIBRARY_PATH",
    "LD_AUDIT",
    "LD_DEBUG_OUTPUT",
    "GLIBC_TUNABLES",
];
/// Number of [`ENV_SECURITY_NAMES`]: the most values one record carries (the last occurrence of
/// each name is kept; a repeat also sets its [`ENV_FLAG_REPEATED_SHIFT`] bit).
pub const ENV_SLOT_COUNT: usize = ENV_SECURITY_NAMES.len();
/// Bytes one captured entry takes in the record: `NAME=value` and its NUL, so the value has
/// `ENV_SLOT_BYTES - 1 - (NAME.len() + 1)` bytes at most (at least 239). A longer one is cut and
/// marked in [`ExecEvent::env_trunc`]; real values (a library path or a short list of them) are
/// far shorter.
pub const ENV_SLOT_BYTES: usize = 256;
/// [`ExecEvent::env_flags`]: the probe scanned the environment block. Unset, nothing was read
/// (no BTF offsets, or the block could not be located) and userspace falls back to
/// `/proc/<pid>/environ`.
pub const ENV_FLAG_SCANNED: u8 = 1;
/// [`ExecEvent::env_flags`]: the scan stopped before the end of the block (a read failed, or the
/// block is longer than the probe's loop bound), so a variable may have been missed. Userspace
/// adds the `/proc/<pid>/environ` read, which can still be late for a short-lived process.
pub const ENV_FLAG_INCOMPLETE: u8 = 2;
/// [`ExecEvent::env_flags`]: bit `ENV_FLAG_REPEATED_SHIFT + id` is set when the block sets
/// `ENV_SECURITY_NAMES[id]` more than once. The record keeps the last value, the one glibc's
/// loader reads; musl reads the first, so the one that loads may be a value the record does not
/// carry. Bits 3 to 7, one per name.
pub const ENV_FLAG_REPEATED_SHIFT: u32 = 3;
/// Maximum captured length of an xattr name (issue #262 Phase 3): the kernel's own
/// `XATTR_NAME_MAX`. Real names (`security.capability`, `security.selinux`,
/// `user.some_marker`, `trusted.overlay.origin`) are far shorter, but capturing the
/// kernel's actual ceiling rather than a smaller "should be enough" guess means
/// there is no truncation case to silently misreport — an attacker who picked an
/// unusually long name (evasion, or just an unusual but legitimate tool) is exactly
/// the case a smaller buffer would have hidden (review finding, PR #332).
pub const MAX_XATTR_NAME_LEN: usize = 255;
/// Budget for `MountEvent::fs_type` (issue #362) — filesystem type names
/// (`ext4`, `overlay`, `tmpfs`, `fuse.sshfs`, ...) are always short, nowhere near
/// `MAX_PATH_LEN`.
pub const MAX_FS_TYPE_LEN: usize = 32;
/// Kernel's own `MODULE_NAME_LEN` (`include/linux/module.h`) is 56;
/// `delete_module(2)` itself truncates any longer name at that bound before
/// this probe even sees it. Rounded up here for alignment headroom, not
/// because names can be longer.
pub const MAX_MODULE_NAME_LEN: usize = 64;
/// Budget for a `getaddrinfo(3)` query name. RFC 1035's 253-byte domain-name
/// limit fits comfortably; matches `MAX_PATH_LEN`'s existing budget rather
/// than inventing a new number.
pub const MAX_DNS_QUERY_LEN: usize = 256;
/// Maximum `addrinfo` list entries inspected by the DNS uretprobe. This constant
/// bound keeps the verifier's loop analysis finite; a following entry is visible
/// through `answers_truncated`.
pub const MAX_DNS_ANSWERS: usize = 24;
/// Bytes of an outgoing DNS datagram [`DnsUdpQueryEvent`] carries: the 12-byte header, a
/// question name of up to 255 bytes and its 4-byte type and class (271), plus one byte of slack.
/// A name is the signal the DNS-tunnelling rule reads (long, high-entropy labels), so the bound is
/// the size of a whole question, not a short prefix. The copy is one bounded
/// `bpf_probe_read_user_buf`, not a loop.
pub const MAX_DNS_UDP_PAYLOAD: usize = 272;

/// Handler ids in the `SYSCALL_DISPATCH` table that the UDP/53 capture reacts to. The router
/// (`raw_sys_enter`) and the capture program (`raw_dns_udp_enter`) in the eBPF crate, and the
/// table userspace fills from the host syscall ABI, all use these names, so renumbering a handler
/// is a compile error and not a capture that silently stops.
pub const DISPATCH_CONNECT: u32 = 3;
/// See [`DISPATCH_CONNECT`].
pub const DISPATCH_WRITE: u32 = 4;
/// See [`DISPATCH_CONNECT`].
pub const DISPATCH_SENDTO: u32 = 16;
/// Handler id of `openat2(2)` (5.6+, #349). It shares `openat`'s `FileOpenEvent` shape and path
/// filter, differing only in where the flags sit — `openat` keeps them in a register, `openat2`
/// in the caller's `struct open_how` — so it is a handler of its own, not an `openat` alias. The
/// eBPF router and userspace both name it, so a renumbering is a compile error, not a route that
/// silently stops.
pub const DISPATCH_OPENAT2: u32 = 46;
/// Handler of `prlimit64(2)` (#529): a CPU or address-space limit set on a security tool. Named
/// for the same reason as [`DISPATCH_OPENAT2`]: the number after the last positional handler (46)
/// was already taken by it.
pub const DISPATCH_PRLIMIT64: u32 = 47;
/// Handlers of the link family: `symlink(2)`, `symlinkat(2)`, `link(2)` and `linkat(2)`. A program of
/// its own (`raw_link_enter`) reads them, as `raw_prlimit_enter` reads `prlimit64(2)`: the routers
/// are at the verifier's and the map count's limits. One id per syscall because the argument
/// layouts differ; numbered after [`DISPATCH_PRLIMIT64`].
pub const DISPATCH_SYMLINK: u32 = 48;
/// See [`DISPATCH_SYMLINK`].
pub const DISPATCH_SYMLINKAT: u32 = 49;
/// See [`DISPATCH_SYMLINK`].
pub const DISPATCH_LINK: u32 = 50;
/// See [`DISPATCH_SYMLINK`].
pub const DISPATCH_LINKAT: u32 = 51;
/// Handlers of the positional and vectored writes: `pwrite64(2)`, `writev(2)`, `pwritev(2)` and
/// `pwritev2(2)`. They feed the same [`FileWriteEvent`] and ring as `write(2)` ([`DISPATCH_WRITE`]),
/// so the volume signals (ransomware write volume) see a process that writes with them too.
/// `pwrite64` has `write`'s argument layout and is routed to its handler by `raw_sys_enter`; the
/// other three carry an `iovec` array and are read by a program of their own
/// (`raw_writev_enter`), which sums the lengths in a bounded loop the routers have no verifier
/// budget for. One id per syscall, numbered after [`DISPATCH_LINKAT`].
pub const DISPATCH_PWRITE64: u32 = 52;
/// See [`DISPATCH_PWRITE64`].
pub const DISPATCH_WRITEV: u32 = 53;
/// See [`DISPATCH_PWRITE64`].
pub const DISPATCH_PWRITEV: u32 = 54;
/// See [`DISPATCH_PWRITE64`].
pub const DISPATCH_PWRITEV2: u32 = 55;
/// Vectored UDP/socket send syscalls (`sendmsg(2)` and `sendmmsg(2)`): routed to a dedicated
/// `sys_enter` program (`raw_sendmsg_enter`) that reads `msghdr`/`mmsghdr` and feeds
/// `UDP_SEND_EVENTS`.
pub const DISPATCH_SENDMSG: u32 = 56;
/// See [`DISPATCH_SENDMSG`].
pub const DISPATCH_SENDMMSG: u32 = 57;
/// Maximum `iovec` entries summed per `sendmsg`/`sendmmsg` call in `raw_sendmsg_enter`.
pub const MAX_SENDMSG_IOV: usize = 8;
/// Zero-copy / kernel-copy write syscalls (`sendfile(2)`, `copy_file_range(2)`, `splice(2)`):
/// routed through `raw_writev_enter` to emit [`FileWriteEvent`] for the output descriptor.
pub const DISPATCH_SENDFILE: u32 = 58;
/// See [`DISPATCH_SENDFILE`].
pub const DISPATCH_COPY_FILE_RANGE: u32 = 59;
/// Maximum syscall id in each ABI dispatch slice (`[0..MAX_SYSCALL_ID)` native,
/// `[MAX_SYSCALL_ID..SYSCALL_DISPATCH_LEN)` i386 compat).
pub const MAX_SYSCALL_ID: u32 = 1024;
/// Base index in `SYSCALL_DISPATCH` for i386 compat (`int 0x80`) syscalls on `x86_64`.
pub const SYSCALL_COMPAT_OFFSET: u32 = MAX_SYSCALL_ID;
/// Total entries in `SYSCALL_DISPATCH` (native + compat).
pub const SYSCALL_DISPATCH_LEN: u32 = MAX_SYSCALL_ID * 2;
/// Bit 30 (`__X32_SYSCALL_BIT`) set on `orig_ax` by x32 ABI syscalls on `x86_64`.
pub const X32_SYSCALL_BIT: i64 = 0x4000_0000;

/// See [`DISPATCH_SENDFILE`].
pub const DISPATCH_SPLICE: u32 = 60;
/// i386 `socketcall(call, args_ptr)` multiplexer (syscall 102) on `x86_64` compat.
pub const DISPATCH_SOCKETCALL: u32 = 61;
/// How many `iovec` entries of a `writev`-family call the probe adds up. The loop is a constant
/// bound for the verifier; a call with more entries is reported with the sum of the first
/// [`MAX_IOV_SUMMED`] (a lower bound of what was requested). Typical callers (`printf` family
/// flushes, `sendfile`-less copy loops, language runtimes) pass a handful.
pub const MAX_IOV_SUMMED: usize = 16;

/// `bytes_requested` of a vectored write: the sum of the `iov_len` of the entries read, saturating.
/// Shared by the probe and the tests so the rule that a sum cannot wrap lives in one place.
#[must_use]
pub const fn iov_total(sum: u64, iov_len: u64) -> u64 {
    sum.saturating_add(iov_len)
}
/// Budget for TLS plaintext capture (first N bytes). Chosen to fit comfortably
/// in a ring-buffer event with metadata while staying under 512 bytes total.
pub const MAX_TLS_CAPTURE: usize = 256;
/// Budget for readline input capture (full command line). Interactive shell
/// commands rarely exceed this length; longer inputs are truncated at capture time.
pub const MAX_READLINE_INPUT: usize = 512;

/// Metadata common to every wire event: identity of the emitting process.
/// `uid`/`gid` come from `bpf_get_current_uid_gid()` (low/high 32 bits).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct EventMeta {
    /// Thread-group ID (`tgid`) of the emitting process, as `bpf_get_current_pid_tgid() >> 32`.
    pub pid: u32,
    /// Parent PID (`real_parent->tgid`). Since issue #53 this comes from the
    /// `PROC_LINEAGE` fork-tracking map (`sched_process_fork` + `/proc` priming), not
    /// a frozen-offset `task_struct` walk — `0` when the parent forked before the
    /// probe attached and priming missed it.
    pub ppid: u32,
    /// UID of the emitting task (low 32 bits of `bpf_get_current_uid_gid()`).
    pub uid: u32,
    /// GID of the emitting task (high 32 bits of `bpf_get_current_uid_gid()`).
    pub gid: u32,
    /// `bpf_ktime_get_ns()`: nanoseconds since boot (monotonic), NOT epoch — the
    /// loader adds the boot-to-epoch offset during normalization.
    pub timestamp_ns: u64,
    /// Short command name (`bpf_get_current_comm`): NUL-terminated, kernel-truncated to 15 bytes.
    pub comm: [u8; TASK_COMM_LEN],
    /// `bpf_get_current_cgroup_id()`, captured at probe time, not resolved lazily
    /// against `/proc` at drain time (issue #204) — the userspace loader maps this
    /// to a container id by inode against cgroupfs. `0` if the helper failed.
    pub cgroup_id: u64,
    /// Which incarnation of `pid` this is, copied from `PROC_LINEAGE` by
    /// `fill_lineage` (issue #519). `0` when the pid had no lineage entry. Equality
    /// between two events with the same `pid` is the only meaning it has: see
    /// `schema::EventMeta::process_generation`.
    pub process_generation: u64,
    /// The same stamp for `ppid`, as `PROC_LINEAGE` recorded it at the fork (issue
    /// #519): a lookup keyed on the parent's pid (`resolve_comm(ppid)`) needs the
    /// parent's incarnation, not the child's. `0` when unknown.
    pub parent_generation: u64,
}

/// Process execution (`sched:sched_process_exec`, success only).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecEvent {
    /// The process that called `exec`, after the exec (`comm` is the new image's short name).
    pub meta: EventMeta,
    /// Authoritative executed-image path: the kernel's `bprm->filename`, read from the
    /// `sched_process_exec` tracepoint's `__data_loc filename` field. NOT `argv[0]`,
    /// which the caller sets freely (`execve("/tmp/x", {"/usr/bin/sshd"}, …)`).
    /// `\0`-terminated, truncated at `MAX_PATH_LEN` (a sensor property).
    pub image: [u8; MAX_PATH_LEN],
    /// Valid bytes in `image`, NUL excluded.
    pub image_len: u16,
    /// Parent short name at exec time, from the `PROC_LINEAGE` map. Empty when the
    /// parent forked before the probe attached and `/proc` priming missed it.
    pub pcomm: [u8; TASK_COMM_LEN],
    /// The parent's own parent (`PROC_LINEAGE[ppid].ppid`), `0` when unknown. A parent
    /// that forked and never exec'd (a subshell: `$(...)`, a pipeline stage) runs the image
    /// of the process that forked it, so this is how userspace answers for it (#784).
    pub grandparent_pid: u32,
    /// `1` when the parent's `PROC_LINEAGE` entry says it has exec'd since it forked (the
    /// entry's `execd`), `0` when it has not (or when `grandparent_pid` is `0`, no parent
    /// entry). Userspace answers for a parent with its forker's image only when this is `0`
    /// (#784). Also keeps `grandparent_generation` 8-aligned with no implicit padding.
    pub parent_execd: u32,
    /// The stamp of `grandparent_pid` as the parent's fork recorded it
    /// (`PROC_LINEAGE[ppid].parent_generation`), `0` when unknown.
    pub grandparent_generation: u64,
    /// `mm->arg_end - mm->arg_start` at the exec, saturated at `u32::MAX`; `0` when the probe did
    /// not read the argument block (no BTF offsets, or the reads failed).
    pub argv_total: u32,
    /// Bytes of the head window that follow this struct in the record (see [`ExecRecord`]):
    /// the whole block when it fits in [`ARGV_WINDOW_BYTES`], else [`ARGV_HEAD_BYTES`]; `0` when
    /// the head read failed.
    pub argv_head_len: u16,
    /// Bytes of the tail window that follow the head: [`ARGV_TAIL_BYTES`] for a block over
    /// [`ARGV_WINDOW_BYTES`] whose tail read succeeded, else `0`.
    pub argv_tail_len: u16,
    /// Number of environment entries that follow the argv bytes in the record, one
    /// [`ENV_SLOT_BYTES`] slot each: at most [`ENV_SLOT_COUNT`].
    pub env_count: u8,
    /// [`ENV_FLAG_SCANNED`], [`ENV_FLAG_INCOMPLETE`] and the [`ENV_FLAG_REPEATED_SHIFT`] bits.
    pub env_flags: u8,
    /// Bit `k` is set when entry `k` filled its slot and was cut.
    pub env_trunc: u8,
    /// Entry `k` is the one of `ENV_SECURITY_NAMES[env_ids[k]]`, for `k < env_count`.
    pub env_ids: [u8; ENV_SLOT_COUNT],
}

/// The exec probe's per-CPU scratch: the fixed [`ExecEvent`], room for the argv windows and, right
/// after the argv bytes, the environment values. Only
/// `size_of::<ExecEvent>() + argv_head_len + argv_tail_len + env_count * ENV_SLOT_BYTES` bytes of it
/// are emitted, so a short command line with no allowlisted variable costs the ring only its own
/// bytes ("Wire and ring").
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ExecRecord {
    /// The fixed part: sent first, `size_of::<ExecEvent>()` bytes.
    pub event: ExecEvent,
    /// `argv[..head]` then `argv[head..head + tail]` (the head window, then the tail window), and
    /// right after them the environment values, packed: the probe writes value `k` at
    /// `argv_len + k * ENV_SLOT_BYTES`.
    pub windows: [u8; ARGV_WINDOW_BYTES + ENV_SLOT_COUNT * ENV_SLOT_BYTES],
}

// The probe emits `size_of::<ExecEvent>() + n` bytes of an `ExecRecord` and the parser reads the
// windows right after the fixed part: both rely on `windows` starting where `event` ends.
const _: () =
    assert!(core::mem::offset_of!(ExecRecord, windows) == core::mem::size_of::<ExecEvent>());

/// The argument bytes an exec record carried, as [`parse_exec_record`] validated them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecArgv<'a> {
    /// `ExecEvent::argv_total`: the size of the whole block, `0` when it was not read.
    pub total: u32,
    /// The head window: the whole block when `tail` is empty and `head.len() == total`.
    pub head: &'a [u8],
    /// The tail window, the last bytes of the block; empty when the block fit or the read failed.
    pub tail: &'a [u8],
}

/// The environment values an exec record carried, as [`parse_exec_record`] validated them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExecEnv<'a> {
    /// `ExecEvent::env_flags`.
    pub flags: u8,
    count: usize,
    trunc: u8,
    ids: [u8; ENV_SLOT_COUNT],
    /// `count` slots of [`ENV_SLOT_BYTES`] bytes, each a NUL-terminated `NAME=value`.
    slots: &'a [u8],
}

impl<'a> ExecEnv<'a> {
    /// Whether the probe scanned the environment ([`ENV_FLAG_SCANNED`]). When it did not, nothing
    /// is known about the environment and the caller reads `/proc/<pid>/environ`.
    #[must_use]
    pub fn scanned(&self) -> bool {
        self.flags & ENV_FLAG_SCANNED != 0
    }

    /// Whether the scan may have missed a variable ([`ENV_FLAG_INCOMPLETE`]).
    #[must_use]
    pub fn incomplete(&self) -> bool {
        self.flags & ENV_FLAG_INCOMPLETE != 0
    }

    /// The names the block sets more than once ([`ENV_FLAG_REPEATED_SHIFT`]), in table order.
    pub fn repeated_names(&self) -> impl Iterator<Item = &'static str> + '_ {
        ENV_SECURITY_NAMES
            .iter()
            .enumerate()
            .filter(move |(id, _)| self.flags & (1 << (ENV_FLAG_REPEATED_SHIFT + *id as u32)) != 0)
            .map(|(_, name)| *name)
    }

    /// The captured variables in the order the probe found them: the name, the value up to its
    /// NUL, and whether the entry was cut at [`ENV_SLOT_BYTES`].
    pub fn values(&self) -> impl Iterator<Item = (&'static str, &'a [u8], bool)> + '_ {
        (0..self.count).filter_map(move |k| {
            let name = ENV_SECURITY_NAMES.get(usize::from(self.ids[k]))?;
            let slot = self
                .slots
                .get(k * ENV_SLOT_BYTES..(k + 1) * ENV_SLOT_BYTES)?;
            let end = slot.iter().position(|&b| b == 0).unwrap_or(slot.len());
            // The slot holds the whole `NAME=value` entry the probe copied; the name is known from
            // the id, so the prefix is dropped. An entry that does not start with it is not one the
            // probe writes: it is skipped.
            let value = slot[..end]
                .strip_prefix(name.as_bytes())?
                .strip_prefix(b"=")?;
            Some((*name, value, self.trunc & (1 << k) != 0))
        })
    }
}

/// Why an exec record was refused. The record comes from the kernel, but its lengths describe
/// bytes a process chose, so every one is checked before any is used.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecRecordError {
    /// Shorter than the fixed [`ExecEvent`].
    Short,
    /// The head and tail lengths are not a shape the probe writes (over a window, a tail without
    /// a full head, a head that does not match `argv_total`).
    BadLengths,
    /// Shorter than the fixed part plus the head and tail lengths it announces.
    Truncated,
}

/// Reads one exec record from the ring: the fixed [`ExecEvent`], the argv windows, then the
/// environment values.
///
/// Accepts exactly the shapes the probe writes, so a record whose lengths disagree is refused,
/// never read past its end. The argv block has three shapes:
/// - nothing read: `head == 0` and `tail == 0`, any `total` (the `/proc` fallback);
/// - a block that fits: `head == total <= ARGV_WINDOW_BYTES`, `tail == 0`;
/// - a block over the window: `head == ARGV_HEAD_BYTES`, `tail` either `ARGV_TAIL_BYTES` or `0`
///   (the tail read failed).
///
/// The environment is `env_count <= ENV_SLOT_COUNT` values, each named by an `env_ids` entry that
/// indexes [`ENV_SECURITY_NAMES`], at most once.
///
/// # Errors
/// [`ExecRecordError`] when the record is short or its lengths are not one of those shapes.
pub fn parse_exec_record(
    item: &[u8],
) -> Result<(ExecEvent, ExecArgv<'_>, ExecEnv<'_>), ExecRecordError> {
    let fixed = core::mem::size_of::<ExecEvent>();
    if item.len() < fixed {
        return Err(ExecRecordError::Short);
    }
    // SAFETY: `item` holds at least `size_of::<ExecEvent>()` bytes (checked above), `ExecEvent`
    // is `repr(C)` plain old data valid for any bit pattern, and `read_unaligned` makes no
    // alignment assumption about the ring buffer's bytes.
    let event = unsafe { core::ptr::read_unaligned(item.as_ptr().cast::<ExecEvent>()) };
    let (total, head, tail) = (
        event.argv_total as usize,
        usize::from(event.argv_head_len),
        usize::from(event.argv_tail_len),
    );
    let shape_ok = match (head, tail) {
        (0, 0) => true,
        (h, 0) if total <= ARGV_WINDOW_BYTES => h == total,
        (ARGV_HEAD_BYTES, 0 | ARGV_TAIL_BYTES) => total > ARGV_WINDOW_BYTES,
        _ => false,
    };
    let count = usize::from(event.env_count);
    let ids = event.env_ids;
    let env_ok = count <= ENV_SLOT_COUNT
        && ids[..count.min(ENV_SLOT_COUNT)]
            .iter()
            .enumerate()
            .all(|(k, &id)| usize::from(id) < ENV_SLOT_COUNT && !ids[..k].contains(&id));
    if !shape_ok || !env_ok {
        return Err(ExecRecordError::BadLengths);
    }
    let argv_len = head + tail;
    let bytes = item
        .get(fixed..fixed + argv_len + count * ENV_SLOT_BYTES)
        .ok_or(ExecRecordError::Truncated)?;
    let (argv, slots) = bytes.split_at(argv_len);
    let (head, tail) = argv.split_at(head);
    Ok((
        event,
        ExecArgv {
            total: event.argv_total,
            head,
            tail,
        },
        ExecEnv {
            flags: event.env_flags,
            count,
            trunc: event.env_trunc,
            ids,
            slots,
        },
    ))
}

/// Value of the `PROC_LINEAGE` fork-tracking map: a pid's parent identity, captured
/// from `sched:sched_process_fork` (`parent_pid`/`parent_comm` tracepoint fields — no
/// `task_struct` offsets) or primed from `/proc/<pid>/stat` at startup. Replaces the
/// per-kernel frozen-offset `real_parent->tgid` walk that returned garbage off the
/// binding kernel (issue #53). Also written from userspace, so the layout is shared.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct LineageEntry {
    /// The parent's pid (tgid) at fork time.
    pub ppid: u32,
    /// The parent's short name at fork time, NUL-padded to 15 bytes.
    pub comm: [u8; TASK_COMM_LEN],
    /// `1` once this process has exec'd since the fork that created the entry (set by the exec
    /// probe), `0` for a process that forked and has not exec'd: a subshell, which runs its
    /// forker's image (#784). A process primed from `/proc` is `1`: it predates the agent and
    /// nothing says it never exec'd, which is the safe reading. Also keeps `generation`
    /// 8-aligned without implicit padding bytes.
    pub execd: u32,
    /// Stamp of this incarnation of the pid (issue #519): `bpf_ktime_get_ns()` at the
    /// fork, or `PRIMED_GENERATION_BIT | starttime` for a process primed from `/proc`.
    pub generation: u64,
    /// `generation` of `ppid` at the time of the fork (the parent's own
    /// `PROC_LINEAGE` entry), `0` when the parent had none. Lets an event name the
    /// parent's incarnation, which the parent's pid alone cannot (issue #519).
    pub parent_generation: u64,
}

/// Top bit of a [`LineageEntry::generation`] primed from `/proc/<pid>/stat`. Keeps a
/// primed stamp (clock ticks since boot) from ever equalling a live one
/// (`bpf_ktime_get_ns()`, nanoseconds since boot, which never reaches bit 63).
pub const PRIMED_GENERATION_BIT: u64 = 1 << 63;

/// File open (`syscalls:sys_enter_openat`). `path` is the raw path passed by the
/// caller; the kernel does not resolve it. `dfd` says what it is relative to, and the
/// userspace normalizer resolves it (v30).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileOpenEvent {
    /// The opening process.
    pub meta: EventMeta,
    /// The path argument of `openat`, raw, NUL-padded, cut at `MAX_PATH_LEN`.
    pub path: [u8; MAX_PATH_LEN],
    /// Valid bytes in `path`.
    pub path_len: u16,
    /// The `open(2)` flags (`O_RDONLY`, `O_CREAT`, ...), raw.
    pub flags: u32,
    /// The directory fd `path` is relative to: `openat(2)`'s first argument, or `AT_FDCWD`
    /// (-100) for `open(2)`, which has none. The kernel ignores it for an absolute path. The
    /// userspace normalizer uses it to turn a relative path into an absolute one (v30).
    pub dfd: i32,
    /// Zero unless the probe stored the caller's working directory (v31): see
    /// [`OPEN_CWD_COMPLETE`] and [`OPEN_CWD_DEPTH_MASK`]. Also keeps the `i32` above from
    /// leaving implicit trailing padding for the `aya::Pod` impl to hide.
    pub cwd: u32,
}

/// Where in [`FileOpenEvent::path`] the working directory's names start, when
/// [`FileOpenEvent::cwd`] says the probe stored them. The raw relative path occupies the first
/// half, and the probe stores nothing when it is longer than this offset.
pub const OPEN_CWD_OFFSET: usize = 128;
/// Names of the working directory the probe stores: one slot per directory, the working directory
/// first and its parent next, up to the root. Six slots of [`OPEN_CWD_SLOT_LEN`] bytes end at
/// byte 254 of the path buffer.
pub const OPEN_CWD_SLOTS: usize = 6;
/// Bytes of one slot: a name of up to 20 bytes and its NUL. A longer name, or more than
/// [`OPEN_CWD_SLOTS`] directories, leaves `cwd` at zero.
pub const OPEN_CWD_SLOT_LEN: usize = 21;
/// [`FileOpenEvent::cwd`] bit set when the slots hold the whole working directory: the walk
/// reached the root of the root mount without truncating a name or running out of slots.
pub const OPEN_CWD_COMPLETE: u32 = 1 << 8;
/// [`FileOpenEvent::cwd`] bits holding the number of slots in use.
pub const OPEN_CWD_DEPTH_MASK: u32 = 0xff;

const _: () = assert!(
    OPEN_CWD_OFFSET + OPEN_CWD_SLOTS * OPEN_CWD_SLOT_LEN <= MAX_PATH_LEN,
    "the working directory slots must fit in the path buffer"
);

/// [`FileOpenEvent::flags`] bit set by the probe when an `openat2(2)` open's flags could not be
/// read from the caller's `struct open_how` (#349): the flags are unknown, but the open is still
/// reported. Bit 23 sits just above the real `open(2)` flags (`__O_TMPFILE`, `0x0040_0000`, is the
/// highest) and outside `OPEN_FLAGS_MASK`, so userspace strips it and reports `flags = 0`, and no
/// process can forge it onto a reported open. The path filter treats it as not-a-read
/// ([`openat2_event_flags`], [`is_filtered_path`]), so an unreadable `open_how` is never dropped as
/// a read — the mistake that must not recur.
pub const FILE_OPEN_FLAGS_UNREAD: u32 = 1 << 23;

/// The [`FileOpenEvent::flags`] of an `openat2(2)` open, from the outcome of reading `how->flags`.
/// `Some` is the real flags; `None` (the read faulted) yields [`FILE_OPEN_FLAGS_UNREAD`] so the
/// event is still emitted and the path filter cannot drop it as a read (#349). An unreadable
/// `open_how` dropping the event instead of emitting it is the regression this guards against.
#[must_use]
pub fn openat2_event_flags(how_flags: Option<u64>) -> i64 {
    match how_flags {
        Some(flags) => flags as i64,
        None => i64::from(FILE_OPEN_FLAGS_UNREAD),
    }
}

/// File write (`syscalls:sys_enter_write`, `pwrite64`, `writev`, `pwritev`, `pwritev2`). No path: `write(2)`
/// takes a file descriptor, and this sensor resolves no fd→path mapping (see the
/// `WIRE_VERSION` v6 changelog above) — a volume/frequency signal for burst-write
/// detection (ransomware, mass tampering), not a per-write path trail.
/// `bytes_requested` is the caller's `count` argument, read at syscall entry — the
/// actual bytes written (the syscall's return value) is not observed here. For the vectored
/// calls it is the sum of the first [`MAX_IOV_SUMMED`] `iov_len`s.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileWriteEvent {
    /// The writing process.
    pub meta: EventMeta,
    /// The file descriptor written to, in the writer's table.
    pub fd: u32,
    /// The `count` argument at syscall entry, not the bytes actually written.
    pub bytes_requested: u64,
}

/// File delete (`syscalls:sys_enter_unlink`/`sys_enter_unlinkat`). `path` is the raw
/// path passed by the caller, not resolved against `dfd` — same known limitation as
/// `FileOpenEvent::path`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileDeleteEvent {
    /// The deleting process.
    pub meta: EventMeta,
    /// The path argument of `unlink`/`unlinkat`, raw, NUL-padded, cut at `MAX_PATH_LEN`.
    pub path: [u8; MAX_PATH_LEN],
    /// Valid bytes in `path`.
    pub path_len: u16,
}

/// File rename (`syscalls:sys_enter_rename`/`sys_enter_renameat`/
/// `sys_enter_renameat2`). Both `old_path`/`new_path` are raw caller-supplied paths,
/// not resolved in the kernel: `old_dfd`/`new_dfd` carry the directory fds they are
/// relative to (`AT_FDCWD`, -100, for `rename(2)` and for a `renameat` that passed
/// it), and the userspace normalizer resolves a relative path against them (#515).
/// The classic ransomware signal (`document.docx` → `document.docx.encrypted`) lives
/// entirely in `new_path`'s suffix, no fd resolution needed to see it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileRenameEvent {
    /// The renaming process.
    pub meta: EventMeta,
    /// The source path, raw, NUL-padded, cut at `MAX_PATH_LEN`.
    pub old_path: [u8; MAX_PATH_LEN],
    /// Valid bytes in `old_path`.
    pub old_path_len: u16,
    /// The destination path, raw, NUL-padded, cut at `MAX_PATH_LEN`.
    pub new_path: [u8; MAX_PATH_LEN],
    /// Valid bytes in `new_path`.
    pub new_path_len: u16,
    /// The `renameat2(2)` flags, masked to the three the kernel defines
    /// ([`RENAME_NOREPLACE`], [`RENAME_EXCHANGE`], [`RENAME_WHITEOUT`]); zero for `rename(2)` and
    /// `renameat(2)`, which take none. Takes the slot of the explicit padding the `i32`s below
    /// needed (wire v34), so the layout is unchanged.
    pub flags: u16,
    /// Directory fd `old_path` is relative to; `AT_FDCWD` (-100) for the working directory.
    pub old_dfd: i32,
    /// Directory fd `new_path` is relative to; `AT_FDCWD` (-100) for the working directory.
    pub new_dfd: i32,
}

/// `renameat2(2)` flag: fail rather than replace an existing `new_path`.
pub const RENAME_NOREPLACE: u32 = 1;
/// `renameat2(2)` flag: swap the two paths atomically, both must exist. The content that was at
/// `old_path` is at `new_path` afterwards and the content of `new_path` is at `old_path`.
pub const RENAME_EXCHANGE: u32 = 2;
/// `renameat2(2)` flag: leave a whiteout at `old_path` (overlay and union filesystems).
pub const RENAME_WHITEOUT: u32 = 4;

/// The [`FileRenameEvent::flags`] of a `renameat2(2)` call, from its raw `flags` argument: only
/// the three defined bits are kept, so an unknown bit the kernel would refuse with `EINVAL`
/// cannot reach the ring and the value always fits the `u16` slot. The argument is an `unsigned
/// int` in a 64-bit register whose upper half is unspecified, which the mask drops too.
#[must_use]
pub const fn renameat2_event_flags(raw: u64) -> u16 {
    (raw & (RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT) as u64) as u16
}

/// Whether `flags` (a [`FileRenameEvent::flags`]) carry [`RENAME_EXCHANGE`].
#[must_use]
pub const fn is_rename_exchange(flags: u16) -> bool {
    flags as u32 & RENAME_EXCHANGE != 0
}

/// [`FileLinkEvent::kind`]: `symlink(2)` and `symlinkat(2)`.
pub const LINK_KIND_SYMLINK: u8 = 0;
/// [`FileLinkEvent::kind`]: `link(2)` and `linkat(2)`, a hard link.
pub const LINK_KIND_HARDLINK: u8 = 1;

/// `linkat(2)` flag: follow a symbolic link in `oldpath` (what `link(2)` does not do on Linux
/// unless the filesystem says so). The `O_TMPFILE` idiom links `/proc/self/fd/<n>` with it.
pub const AT_SYMLINK_FOLLOW: u32 = 0x400;
/// `linkat(2)` flag: `oldpath` may be empty, naming the file `olddirfd` itself.
pub const AT_EMPTY_PATH: u32 = 0x1000;

/// A new name for a file: `symlink(2)`/`symlinkat(2)` (`syscalls:sys_enter_symlink*`) or
/// `link(2)`/`linkat(2)` (`syscalls:sys_enter_link*`). The read-through-a-link bypass: an `open`
/// of `/tmp/x` reports `/tmp/x`, never the `/etc/shadow` it points at, and the path filter drops a
/// read under `/tmp` anyway, so the link's creation is the only place the target is named.
///
/// `target` is what the link points at: for a symlink the string stored in it, raw, resolved
/// against nothing (the kernel resolves it from the link's own directory when the link is
/// followed); for a hard link the existing file's path, relative to `target_dfd` like any
/// `*at` path. `link_path` is the new name, relative to `link_dfd`. Both are raw caller strings,
/// resolved by the userspace normalizer as for a rename (#515).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileLinkEvent {
    /// The process creating the link.
    pub meta: EventMeta,
    /// What the link points at (symlink contents, or the hard link's existing file), raw,
    /// NUL-padded, cut at `MAX_PATH_LEN`.
    pub target: [u8; MAX_PATH_LEN],
    /// Valid bytes in `target`.
    pub target_len: u16,
    /// The new name, raw, NUL-padded, cut at `MAX_PATH_LEN`.
    pub link_path: [u8; MAX_PATH_LEN],
    /// Valid bytes in `link_path`.
    pub link_path_len: u16,
    /// [`LINK_KIND_SYMLINK`] or [`LINK_KIND_HARDLINK`].
    pub kind: u8,
    /// Explicit padding so the fields below are 4-aligned without implicit padding bytes.
    /// Always zero.
    pub reserved: [u8; 3],
    /// The `linkat(2)` flags ([`AT_SYMLINK_FOLLOW`], [`AT_EMPTY_PATH`]); zero for the others.
    pub flags: u32,
    /// Directory fd `target` is relative to: `linkat`'s `olddirfd`, `AT_FDCWD` (-100) for `link`
    /// and for a symlink, whose target string is never relative to a directory fd.
    pub target_dfd: i32,
    /// Directory fd `link_path` is relative to: `symlinkat`'s `newdirfd` or `linkat`'s
    /// `newdirfd`; `AT_FDCWD` (-100) for `symlink` and `link`.
    pub link_dfd: i32,
    /// Explicit tail padding to the 8-byte alignment of `meta`. Always zero.
    pub reserved2: u32,
}

/// File permission change (`syscalls:sys_enter_chmod`/`sys_enter_fchmodat`, issue #262
/// Phase 2). `path` is the raw path passed by the caller, not resolved against `dfd` —
/// same known limitation as `FileOpenEvent::path`. `fchmod(2)` (fd-only) is deferred.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileChmodEvent {
    /// The process changing the mode.
    pub meta: EventMeta,
    /// The path argument, raw, NUL-padded, cut at `MAX_PATH_LEN`.
    pub path: [u8; MAX_PATH_LEN],
    /// Valid bytes in `path`.
    pub path_len: u16,
    /// The requested mode bits (`umode_t`), truncated to 32 bits — the tracepoint
    /// promotes it to 8 bytes on the wire but only the low 16 bits are ever
    /// meaningful (permission bits plus setuid/setgid/sticky).
    pub mode: u32,
}

/// File ownership change (`syscalls:sys_enter_chown`/`sys_enter_lchown`/
/// `sys_enter_fchownat`, issue #262 Phase 2). `path` is the raw path passed by the
/// caller, not resolved against `dfd` — same known limitation as
/// `FileOpenEvent::path`. `fchown(2)` (fd-only) is deferred. `uid`/`gid` of
/// `(uid_t)-1`/`(gid_t)-1` (i.e. `u32::MAX`) mean "leave unchanged" per `chown(2)`'s
/// own semantics — passed through as-is, not specially interpreted here.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileChownEvent {
    /// The process changing the owner.
    pub meta: EventMeta,
    /// The path argument, raw, NUL-padded, cut at `MAX_PATH_LEN`.
    pub path: [u8; MAX_PATH_LEN],
    /// Valid bytes in `path`.
    pub path_len: u16,
    /// The requested owner, `u32::MAX` for "leave unchanged".
    pub uid: u32,
    /// The requested group, `u32::MAX` for "leave unchanged".
    pub gid: u32,
}

/// [`FileSetTimeEvent::flags`]: the access time in this request is one the caller chose.
pub const SET_TIME_ATIME: u16 = 1 << 0;
/// [`FileSetTimeEvent::flags`]: the modification time in this request is one the caller chose.
pub const SET_TIME_MTIME: u16 = 1 << 1;
/// [`FileSetTimeEvent::flags`]: the path is incomplete, the dentry chain was deeper than
/// [`SET_TIME_COMPONENTS`] or a name was longer than [`SET_TIME_COMPONENT_LEN`] - 1 bytes.
pub const SET_TIME_TRUNCATED: u16 = 1 << 2;
/// Dentry names [`FileSetTimeEvent`] carries, the file's own name first.
pub const SET_TIME_COMPONENTS: usize = 8;
/// Bytes of one name slot, NUL included.
pub const SET_TIME_COMPONENT_LEN: usize = 32;

/// Explicit timestamp request (`inode_setattr` LSM hook, #1036/#1044). The hook gets a dentry,
/// not a path (`bpf_d_path` is not allowed on it), so the probe copies the names on the dentry
/// chain into fixed slots (a constant-bound loop the verifier can follow) and userspace joins
/// them: `components[0]` is the file's own name, the next its directory, and so on up to the
/// filesystem root. A path on another mount than `/` therefore lacks its mount prefix. The
/// times are the raw `timespec64` of `struct iattr`, meaningful only for the fields named in
/// `flags`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileSetTimeEvent {
    /// The process changing the timestamps.
    pub meta: EventMeta,
    /// Dentry names, NUL-padded: `components[0]` is the file, then its parents toward the root. Only the first `depth` are filled.
    pub components: [[u8; SET_TIME_COMPONENT_LEN]; SET_TIME_COMPONENTS],
    /// How many slots of `components` are filled.
    pub depth: u8,
    /// Explicit padding. Always zero.
    pub reserved0: u8,
    /// [`SET_TIME_ATIME`] | [`SET_TIME_MTIME`] | [`SET_TIME_TRUNCATED`].
    pub flags: u16,
    /// Explicit padding so the `i64`s below are 8-aligned without implicit padding
    /// bytes. Always zero.
    pub reserved1: u32,
    /// Requested access time, seconds; meaningful only with [`SET_TIME_ATIME`].
    pub atime_sec: i64,
    /// Requested access time, nanoseconds part.
    pub atime_nsec: i64,
    /// Requested modification time, seconds; meaningful only with [`SET_TIME_MTIME`].
    pub mtime_sec: i64,
    /// Requested modification time, nanoseconds part.
    pub mtime_nsec: i64,
}

/// Extended attribute set (`syscalls:sys_enter_setxattr`, issue #262 Phase 3). `path`
/// is the raw path passed by the caller — same known limitation as
/// `FileOpenEvent::path`. `lsetxattr(2)`/`fsetxattr(2)` (symlink/fd-only variants)
/// are deferred, same posture as `chmod`/`chown`'s fd-only siblings. `name` only,
/// not `value` — see this file's `WIRE_VERSION` v12 changelog.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileSetxattrEvent {
    /// The process setting the attribute.
    pub meta: EventMeta,
    /// The path argument, raw, NUL-padded, cut at `MAX_PATH_LEN`.
    pub path: [u8; MAX_PATH_LEN],
    /// Valid bytes in `path`.
    pub path_len: u16,
    /// The attribute name (`user.foo`, `security.capability`, ...), NUL-padded, cut at `MAX_XATTR_NAME_LEN`.
    pub name: [u8; MAX_XATTR_NAME_LEN],
    /// Valid bytes in `name`.
    pub name_len: u16,
}

/// Extended attribute removal (`syscalls:sys_enter_removexattr`, issue #262 Phase 3).
/// Same path/name capture and same deferred fd/symlink-variant posture as
/// `FileSetxattrEvent`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct FileRemovexattrEvent {
    /// The process removing the attribute.
    pub meta: EventMeta,
    /// The path argument, raw, NUL-padded, cut at `MAX_PATH_LEN`.
    pub path: [u8; MAX_PATH_LEN],
    /// Valid bytes in `path`.
    pub path_len: u16,
    /// The attribute name, NUL-padded, cut at `MAX_XATTR_NAME_LEN`.
    pub name: [u8; MAX_XATTR_NAME_LEN],
    /// Valid bytes in `name`.
    pub name_len: u16,
}

/// Outbound network connection (`syscalls:sys_enter_connect`, `AF_INET/AF_INET6` only).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ConnectEvent {
    /// The connecting process.
    pub meta: EventMeta,
    /// Raw bytes of `sin_addr` in memory order — not a native-endian integer, to
    /// avoid the byte-reversal bug observed in real conditions on 2026-08-13
    /// (127.0.0.11 displayed as "11.0.0.127").
    pub daddr_v4: [u8; 4],
    /// Destination address when `is_ipv6`, raw bytes in memory order; zeroed otherwise.
    pub daddr_v6: [u8; 16],
    /// Destination port, host byte order.
    pub dport: u16,
    /// Selects `daddr_v6` (`true`) or `daddr_v4` (`false`).
    pub is_ipv6: bool,
}

/// Socket bind (`syscalls:sys_enter_bind`, `AF_INET/AF_INET6` only, issue #263) — a
/// discrete, real-time trace of a process claiming a local address, same
/// family-filtered sockaddr shape as [`ConnectEvent`]. Distinct from
/// `schema::ListenPortEvent`, which is a periodic poll snapshot (`sensor-linux-netlink`)
/// — this fires once, at the moment of the `bind(2)` call itself, and does not imply
/// `listen(2)` followed (a UDP socket, or a TCP socket bound but never listened,
/// binds too).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SocketBindEvent {
    /// The binding process.
    pub meta: EventMeta,
    /// Bound address when not `is_ipv6`, raw bytes in memory order.
    pub laddr_v4: [u8; 4],
    /// Bound address when `is_ipv6`, raw bytes in memory order; zeroed otherwise.
    pub laddr_v6: [u8; 16],
    /// Bound port, host byte order.
    pub lport: u16,
    /// Selects `laddr_v6` (`true`) or `laddr_v4` (`false`).
    pub is_ipv6: bool,
}

/// Outbound UDP datagram (`syscalls:sys_enter_sendto`, `AF_INET`/`AF_INET6` only,
/// issue #263 Phase 2). Same family-filtered sockaddr read as `ConnectEvent`, plus
/// the caller's requested payload size (`len`, read at syscall entry — not the
/// syscall's return value, so a short send still reports the requested size, same
/// convention as `FileWriteEvent::bytes_requested`). `recvfrom(2)` is deliberately
/// not captured — see this file's `WIRE_VERSION` v9 changelog.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UdpSendEvent {
    /// The sending process.
    pub meta: EventMeta,
    /// Destination address when not `is_ipv6`, raw bytes in memory order.
    pub daddr_v4: [u8; 4],
    /// Destination address when `is_ipv6`, raw bytes in memory order; zeroed otherwise.
    pub daddr_v6: [u8; 16],
    /// Destination port, host byte order.
    pub dport: u16,
    /// Selects `daddr_v6` (`true`) or `daddr_v4` (`false`).
    pub is_ipv6: bool,
    /// The requested payload size (`len` at syscall entry), not the bytes sent.
    pub size: u32,
}

/// Inbound UDP datagram (`syscalls:sys_enter_recvfrom` + `sys_exit_recvfrom`,
/// issue #263) — the sender's address and the bytes actually received. Only
/// emitted on success with a source address. See this file's `WIRE_VERSION` v22
/// changelog for the entry/exit correlation.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct UdpRecvEvent {
    /// The receiving process.
    pub meta: EventMeta,
    /// Sender address when not `is_ipv6`, raw bytes in memory order.
    pub peer_addr_v4: [u8; 4],
    /// Sender address when `is_ipv6`, raw bytes in memory order; zeroed otherwise.
    pub peer_addr_v6: [u8; 16],
    /// Sender port, host byte order.
    pub peer_port: u16,
    /// Selects `peer_addr_v6` (`true`) or `peer_addr_v4` (`false`).
    pub is_ipv6: bool,
    /// Bytes received (the syscall's return value).
    pub size: u32,
}

/// Socket listen (`syscalls:sys_enter_listen`, issue #263 Phase 2) — a discrete,
/// real-time trace of a process transitioning a bound socket into the listening
/// state (backdoor/reverse-shell listener detection, same rationale as
/// `SocketBindEvent`). See this file's `WIRE_VERSION` v10 changelog for the
/// bind-correlation and `addr_resolved` semantics.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SocketListenEvent {
    /// The listening process.
    pub meta: EventMeta,
    /// Bound address when not `is_ipv6`; zeroed unless `addr_resolved`.
    pub laddr_v4: [u8; 4],
    /// Bound address when `is_ipv6`; zeroed unless `addr_resolved`.
    pub laddr_v6: [u8; 16],
    /// Bound port, host byte order; meaningful only when `addr_resolved`.
    pub lport: u16,
    /// Selects `laddr_v6` (`true`) or `laddr_v4` (`false`); meaningful only when `addr_resolved`.
    pub is_ipv6: bool,
    /// Whether `laddr_v4`/`laddr_v6`/`lport`/`is_ipv6` came from a real correlated
    /// `bind(2)` observation. `false` means this sensor never saw a matching
    /// `bind()` for this `(pid, fd)` — the address fields above are zeroed, not
    /// meaningful.
    pub addr_resolved: bool,
    /// The caller's requested backlog (`listen(2)`'s second argument) — a small
    /// value (e.g. 1) on an otherwise-unremarkable listener can itself be a signal
    /// (a quick one-shot reverse-shell listener rarely needs a real accept queue).
    pub backlog: u32,
}

/// Socket accept (`syscalls:sys_enter_accept`/`sys_enter_accept4` +
/// `sys_exit_accept`/`sys_exit_accept4`, issue #263 Phase 2) — a listening socket
/// accepting a new connection, carrying the PEER's address (the connecting
/// client), not the local one. See this file's `WIRE_VERSION` v11 changelog for the
/// `sys_enter`/`sys_exit` correlation mechanism. Only emitted on success.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SocketAcceptEvent {
    /// The accepting process (the server).
    pub meta: EventMeta,
    /// The listening socket's fd (`accept`/`accept4`'s first argument).
    pub listen_fd: u32,
    /// The newly accepted connection's fd (`accept`/`accept4`'s return value).
    pub accepted_fd: u32,
    /// Client address when not `is_ipv6`, raw bytes in memory order.
    pub peer_addr_v4: [u8; 4],
    /// Client address when `is_ipv6`, raw bytes in memory order; zeroed otherwise.
    pub peer_addr_v6: [u8; 16],
    /// Client port, host byte order.
    pub peer_port: u16,
    /// Selects `peer_addr_v6` (`true`) or `peer_addr_v4` (`false`).
    pub is_ipv6: bool,
}

/// Socket creation (`syscalls:sys_enter_socket` + `sys_exit_socket`, issue #263) —
/// context only: the address family, type and protocol the caller asked for, and
/// the fd the kernel handed back. See this file's `WIRE_VERSION` v23 changelog for
/// the `sys_enter`/`sys_exit` correlation. Only emitted on success.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SocketCreateEvent {
    /// The process creating the socket.
    pub meta: EventMeta,
    /// `AF_INET`, `AF_INET6`, `AF_PACKET`, `AF_NETLINK`, ... — not filtered, unlike
    /// `ConnectEvent`/`SocketBindEvent`: a non-IP domain is exactly the signal this
    /// event exists to carry.
    pub domain: i32,
    /// `SOCK_STREAM`, `SOCK_DGRAM`, `SOCK_RAW`, ... masked of `SOCK_CLOEXEC`/
    /// `SOCK_NONBLOCK`, which the kernel ORs into the same argument.
    pub socket_type: i32,
    /// The `protocol` argument (`0` = the type's default, or `IPPROTO_*`).
    pub protocol: i32,
    /// The new fd (`socket(2)`'s return value).
    pub fd: u32,
}

/// Mount/unmount (`syscalls:sys_enter_mount`/`sys_enter_umount`, issue #362 — the
/// latter is `sys_enter_umount`, not `sys_enter_umount2`, despite the libc call
/// being `umount2(2)`; see this file's `WIRE_VERSION` v12 changelog).
/// `source`/`fs_type` are zero-length on an unmount — `umount2(2)` only takes a
/// target path. `move_mount(2)` is not captured here.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MountEvent {
    /// The process calling `mount(2)` or `umount2(2)`.
    pub meta: EventMeta,
    /// The mount target (the only path an unmount takes), NUL-padded, cut at `MAX_PATH_LEN`.
    pub mount_point: [u8; MAX_PATH_LEN],
    /// Valid bytes in `mount_point`.
    pub mount_point_len: u16,
    /// The `source` argument to `mount(2)` (device node, bind-mount source path,
    /// image path). Zero-length on `umount2(2)`, which has none.
    pub source: [u8; MAX_PATH_LEN],
    /// Valid bytes in `source`.
    pub source_len: u16,
    /// Zero-length on `umount2(2)`, which has no filesystem type argument.
    pub fs_type: [u8; MAX_FS_TYPE_LEN],
    /// Valid bytes in `fs_type`.
    pub fs_type_len: u8,
    /// `mount(2)`'s `mountflags & MS_RDONLY`, computed at probe time. Always
    /// `false` on an unmount (`readonly` is not a meaningful `umount2(2)` concept).
    pub readonly: bool,
    /// `true` for `mount(2)`, `false` for `umount2(2)`.
    pub mounted: bool,
}

/// A signal was sent to a watched target: the agent's own pid (`syscalls:sys_enter_kill`/
/// `sys_enter_tgkill`, issue #362, filtered at the probe via `SIGNAL_WATCH_PID`, internal to the
/// ebpf crate), or a process of a listed security unit (`signal:signal_generate`, #1103, filtered
/// via `SIGNAL_WATCH_TOOLS`; `target_pid` is then the target's thread-group id and userspace adds
/// the unit). For the agent's own pid, see this file's `WIRE_VERSION` v12 changelog.
/// `meta` is the SENDER, not the target —
/// same convention as macOS's `SignalToEsClient`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SignalEvent {
    /// The sender of the signal, not the target.
    pub meta: EventMeta,
    /// Signal number, platform-native (`SIGKILL` = 9, `SIGTERM` = 15, ...).
    pub signal: u32,
    /// The target's pid (a thread-group id for the `signal_generate` source).
    pub target_pid: u32,
}

/// `prlimit64(2)` set a CPU or address-space limit on a process of a listed security unit
/// (<https://github.com/synthaea-lab/agent/issues/529>, filtered at the probe via
/// `SIGNAL_WATCH_TOOLS`). `meta` is the caller. `target_pid` is the `pid` argument as the
/// caller passed it, in the caller's pid namespace: it names a host tgid only when the caller
/// runs in the initial pid namespace, which userspace checks.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RlimitEvent {
    /// The process calling `prlimit64(2)`.
    pub meta: EventMeta,
    /// The `pid` argument (never 0: a process limiting itself is dropped at the probe).
    pub target_pid: u32,
    /// `RLIMIT_CPU` (0) or `RLIMIT_AS` (9).
    pub resource: u32,
    /// The new soft limit (`rlim_cur`); `u64::MAX` is `RLIM_INFINITY`.
    pub soft: u64,
    /// The new hard limit (`rlim_max`).
    pub hard: u64,
}

/// User/group identity change (issue #266): `setuid(2)`/`setgid(2)`/
/// `setresuid(2)`/`setresgid(2)`/`setfsuid(2)`/`setfsgid(2)`. The
/// SUID-binary-abuse and privilege-drop/escalation primitive.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IdentityChangeEvent {
    /// The process changing its identity.
    pub meta: EventMeta,
    /// 0=setuid, 1=setgid, 2=setresuid, 3=setresgid, 4=setfsuid, 5=setfsgid.
    pub kind: u8,
    /// The requested id: `setuid`/`setgid`/`setfsuid`/`setfsgid`'s single
    /// argument, or `setresuid`/`setresgid`'s "real" argument.
    pub real: u32,
    /// `setresuid`/`setresgid`'s "effective" argument only — meaningless
    /// (not read) for the other four `kind`s; the userspace loader decides
    /// whether to surface it purely from `kind`, never from this value.
    pub effective: u32,
    /// `setresuid`/`setresgid`'s "saved" argument only — same caveat as
    /// `effective`.
    pub saved: u32,
}

/// eBPF program/map lifecycle capability probe's sibling (issue #266):
/// `capset(2)`. Each set is the full 64-bit capability mask: the low word from
/// `__user_cap_data_struct[0]`, the high word from `[1]` (v17, #457) — `0` for
/// a `_LINUX_CAPABILITY_VERSION_1` header, which has no second element.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct CapSetEvent {
    /// The process calling `capset(2)`.
    pub meta: EventMeta,
    /// `cap_user_header_t.pid` — the target process. `0` means "the calling
    /// process itself" (`capset(2)`'s own documented meaning for pid 0, not
    /// a probe failure sentinel).
    pub target_pid: u32,
    /// The requested effective set, 64-bit mask.
    pub effective: u64,
    /// The requested permitted set, 64-bit mask.
    pub permitted: u64,
    /// The requested inheritable set, 64-bit mask.
    pub inheritable: u64,
}

/// Namespace manipulation (issue #266): `setns(2)` (the container-escape
/// primitive — joining a host namespace from inside a container) and
/// `unshare(2)` (creating a new namespace).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct NamespaceEvent {
    /// The process changing namespace.
    pub meta: EventMeta,
    /// 0 = setns, 1 = unshare.
    pub syscall: u8,
    /// `setns(2)`'s fd argument (an open `/proc/[pid]/ns/*` file). `-1` for
    /// `unshare`.
    pub fd: i32,
    /// `setns(2)`'s `nstype` (a single `CLONE_NEW*` constant, or `0` for
    /// "any"), or `unshare(2)`'s `flags` (a bitmask of one or more
    /// `CLONE_NEW*` bits).
    pub flags: u32,
}

/// Capability-model tampering (issue #457): `prctl(2)`, filtered in-kernel to
/// `PR_SET_SECUREBITS` and `PR_CAPBSET_DROP` (see this file's v19 changelog).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PrctlEvent {
    /// The process calling `prctl(2)`.
    pub meta: EventMeta,
    /// Raw `prctl` option — always 28 (`PR_SET_SECUREBITS`) or 24
    /// (`PR_CAPBSET_DROP`).
    pub option: u32,
    /// `arg2`: the `SECBIT_*` mask, or the capability number to drop. Kept as
    /// `u64` (the syscall's `unsigned long`) so a 64-bit caller's full value
    /// survives.
    pub arg: u64,
}

/// TLS plaintext capture (uprobes on `SSL_read`/`SSL_write`, issue #90).
/// Captures the first `MAX_TLS_CAPTURE` bytes of plaintext before encryption
/// (`SSL_write`) or after decryption (`SSL_read`) for C2 beacon detection.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct TlsCaptureEvent {
    /// The process whose TLS buffer was captured.
    pub meta: EventMeta,
    /// 0 = read (post-decryption), 1 = write (pre-encryption).
    pub direction: u8,
    /// 0 = OpenSSL, 1 = `BoringSSL`, 2 = `GnuTLS`. Identifies which library was probed.
    pub lib_type: u8,
    /// Actual bytes captured (may be less than `MAX_TLS_CAPTURE` if the buffer
    /// passed to `SSL_read`/`SSL_write` was shorter).
    pub bytes_len: u32,
    /// First N bytes of the plaintext buffer. Budget: 256 bytes.
    pub data: [u8; MAX_TLS_CAPTURE],
}

/// Readline input capture (uprobes on bash/zsh readline, issue #90).
/// Captures interactive shell commands at typing time, including shell builtins
/// that never trigger execve (cd, export, alias, etc.).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ReadlineInputEvent {
    /// The shell process that read the line.
    pub meta: EventMeta,
    /// 0 = bash, 1 = zsh. Identifies which shell was probed.
    pub shell_type: u8,
    /// Actual input length (may be less than `MAX_READLINE_INPUT` if truncated).
    pub input_len: u32,
    /// Full command line input. Budget: 512 bytes.
    pub input: [u8; MAX_READLINE_INPUT],
}

/// Kernel module load/unload (issue #264): `init_module(2)` (raw ELF image from
/// memory), `finit_module(2)` (image from an already-open fd), `delete_module(2)`
/// (unload by name). The classic rootkit-installation primitive.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct KernelModuleEvent {
    /// The process loading or unloading the module.
    pub meta: EventMeta,
    /// `delete_module(2)`'s `name` argument — the only one of the three
    /// syscalls that names the module directly (see this file's v12
    /// changelog). Zero-length for `init_module`/`finit_module`.
    pub name: [u8; MAX_MODULE_NAME_LEN],
    /// Valid bytes in `name`.
    pub name_len: u16,
    /// `finit_module(2)`'s fd argument. `-1` for `init_module`/`delete_module`.
    pub fd: i32,
    /// `init_module(2)`'s `len` argument — size in bytes of the raw module
    /// image. `0` for `finit_module`/`delete_module`.
    pub image_len: u64,
    /// `finit_module(2)`/`delete_module(2)`'s `flags` argument. `0` for
    /// `init_module` (no flags argument).
    pub flags: u32,
    /// 0 = `init_module` (load, raw image), 1 = `finit_module` (load, from
    /// fd), 2 = `delete_module` (unload).
    pub action: u8,
}

/// eBPF program/map lifecycle (issue #264): `bpf(2)`, filtered in-kernel to
/// `BPF_MAP_CREATE`/`BPF_PROG_LOAD`/`BPF_PROG_ATTACH` (see this file's v12
/// changelog) — eBPF-based defense evasion and kernel backdoor detection.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct BpfEvent {
    /// The process calling `bpf(2)`.
    pub meta: EventMeta,
    /// Raw `bpf_cmd` value (`<linux/bpf.h>`) — always one of the three
    /// filtered commands above; not decoded to a name here, same
    /// "sensor reports, detection interprets" split as every other raw
    /// syscall-argument field in this crate.
    pub cmd: u32,
}

/// Process debugging/injection primitive (`syscalls:sys_enter_ptrace`, issue #265).
/// Every request is captured unfiltered — `PTRACE_ATTACH`/`PTRACE_POKEDATA`/
/// `PTRACE_SETREGS` against a foreign process is the injection/debugger-abuse
/// pattern this issue targets, and filtering by request code here would just move
/// the detection logic's own job into the sensor.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct PtraceEvent {
    /// The tracer: the process calling `ptrace(2)`.
    pub meta: EventMeta,
    /// The `request` argument (`PTRACE_ATTACH`, `PTRACE_PEEKDATA`, ... — see
    /// `<sys/ptrace.h>`). Kept as the raw integer, not decoded to a name, here —
    /// same "sensor reports, detection interprets" split as everywhere else.
    pub request: u64,
    /// The `pid` argument — the target process being traced/attached/read.
    pub target_pid: u32,
    /// The `addr` argument. Meaningful for the PEEK/POKE*-family requests (the
    /// target address); the kernel ignores it for several other requests, but it
    /// is passed through as-is regardless, same discipline as `FileChownEvent`'s
    /// "leave unchanged" uid/gid sentinel.
    pub addr: u64,
    /// The `data` argument. For POKE* requests, the value written; for several
    /// others, reused as a second pointer (e.g. `PTRACE_GETREGS`'s output buffer).
    pub data: u64,
}

/// Cross-process memory read (`syscalls:sys_enter_process_vm_readv`, issue #265) —
/// reads another process's memory directly, without ptrace's attach/stop
/// choreography. The credential-dumping/memory-scraping primitive on Linux (there
/// is no LSASS equivalent, but the technique — read a target process's heap/stack
/// for secrets — is the same).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessVmReadEvent {
    /// The reading process.
    pub meta: EventMeta,
    /// The `pid` argument — the process being read FROM.
    pub target_pid: u32,
    /// `liovcnt`/`riovcnt`: how many `struct iovec` entries the caller passed on
    /// each side. A real scatter-gather call can span several; only the first
    /// remote entry's length is resolved below (see `remote_iov_len`), not each
    /// one — same "volume signal, not full resolution" tradeoff `FileWriteEvent`
    /// makes for `write(2)`.
    pub local_iov_count: u64,
    /// `riovcnt`: `struct iovec` entries on the target's side.
    pub remote_iov_count: u64,
    /// `remote_iov[0].iov_len` — how many bytes of the target's memory the first
    /// (and, for the overwhelmingly common single-entry call, only) requested
    /// region covers. `0` if `remote_iov_count` is `0` or the read failed.
    pub remote_iov_len: u64,
}

/// Cross-process memory write (`syscalls:sys_enter_process_vm_writev`, issue
/// #265) — the write-direction mirror of [`ProcessVmReadEvent`]: injecting data
/// into another process's memory without `ptrace(PTRACE_POKEDATA, ...)`'s
/// word-at-a-time interface. Classic shellcode-injection primitive.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct ProcessVmWriteEvent {
    /// The writing process.
    pub meta: EventMeta,
    /// The `pid` argument — the process being written TO.
    pub target_pid: u32,
    /// `liovcnt`: `struct iovec` entries on the caller's side.
    pub local_iov_count: u64,
    /// `riovcnt`: `struct iovec` entries on the target's side.
    pub remote_iov_count: u64,
    /// `remote_iov[0].iov_len` — how many bytes are being written into the
    /// target's memory by the first requested region. Same caveats as
    /// [`ProcessVmReadEvent::remote_iov_len`].
    pub remote_iov_len: u64,
}

/// Anonymous in-memory file creation (`syscalls:sys_enter_memfd_create`, issue
/// #265) — the fileless-execution primitive: `memfd_create` + `fexecve`/a written
/// ELF image + `execveat(fd, "", ..., AT_EMPTY_PATH)` runs a binary that never
/// touches a real path on disk.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct MemfdCreateEvent {
    /// The process creating the memfd.
    pub meta: EventMeta,
    /// The caller-supplied display name (`name` argument) — cosmetic only per
    /// `memfd_create(2)` (shows up as the target of `/proc/<pid>/fd/<n>`), not a
    /// real path, but attacker tooling that names it `/tmp/x` or similar to look
    /// like a real file on a process listing is itself a signal.
    pub name: [u8; MAX_PATH_LEN],
    /// Valid bytes in `name`.
    pub name_len: u16,
    /// The `flags` argument (`MFD_CLOEXEC`, `MFD_ALLOW_SEALING`, ...).
    pub flags: u32,
    /// The descriptor `memfd_create(2)` returned (v18, issue #510), read at
    /// `sys_exit_memfd_create`. Always `>= 0`: failed calls emit no event.
    pub fd: i32,
}

/// One IP address returned in a glibc `addrinfo` list.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DnsAnswer {
    /// `AF_INET` or `AF_INET6`; other families are not emitted.
    pub family: u8,
    /// Network-order address bytes; IPv4 uses only the first four bytes.
    pub address: [u8; 16],
}

/// DNS resolution via glibc's `getaddrinfo(3)` (issue #267): the DNS-based
/// C2/tunneling/exfiltration visibility primitive. See this file's
/// `WIRE_VERSION` v16/v25 changelog entries for the uprobe/uretprobe correlation
/// and bounded answer-list capture.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct GetAddrInfoEvent {
    /// The process resolving the name.
    pub meta: EventMeta,
    /// The node name asked for, NUL-padded, cut at `MAX_DNS_QUERY_LEN`.
    pub query: [u8; MAX_DNS_QUERY_LEN],
    /// Valid bytes in `query`.
    pub query_len: u16,
    /// `getaddrinfo(3)`'s return code: `0` on success, a negative `EAI_*`
    /// constant on failure (`EAI_NONAME`, `EAI_AGAIN`, ...) — not decoded to
    /// a name here, same "sensor reports, detection interprets" split as
    /// every other raw syscall/libc return value in this crate. For
    /// `gethostbyname*_r` (agent#240): `0` with at least one address,
    /// `EAI_NONAME` with none, `EAI_SYSTEM` for an errno return.
    pub status: i32,
    /// Number of valid IPv4/IPv6 answers in `answers` (at most
    /// [`MAX_DNS_ANSWERS`]); entries with null addresses or unknown families are
    /// skipped.
    pub answer_count: u8,
    /// True when `ai_next` was non-null after the [`MAX_DNS_ANSWERS`]th inspected
    /// `addrinfo` **node**, not address: without `hints.ai_socktype`, glibc
    /// returns one node per address per socktype (STREAM/DGRAM/RAW), so this can
    /// be set well before `MAX_DNS_ANSWERS` distinct addresses have been seen
    /// (review of #458, old-dov 2026-10-21: a null-hints `getaddrinfo("debian.org")`
    /// measured 8 addresses as 24 nodes). Read it as "more resolver nodes existed
    /// past this point", not "more addresses existed".
    pub answers_truncated: bool,
    /// The first [`MAX_DNS_ANSWERS`] valid IPv4/IPv6 answers in resolver order.
    pub answers: [DnsAnswer; MAX_DNS_ANSWERS],
}

/// A DNS **query** on its way out over a socket to port 53 (issue #458 part 3): the first
/// [`MAX_DNS_UDP_PAYLOAD`] bytes of the datagram, read at syscall entry from `sendto(2)` (an
/// address given, `AF_INET`/`AF_INET6`, port 53) or from `write(2)`/`sendto(2)` with no address
/// on a socket the process `connect(2)`ed to port 53 earlier (what Go's resolver and `send(2)`
/// do). Nothing is parsed in the kernel: userspace reads the question out of `payload`.
///
/// Only emitted while the DNS capture program is attached (`--enable-dns-capture`). `payload_len` is the number of valid bytes, at most
/// [`MAX_DNS_UDP_PAYLOAD`]; a datagram longer than that is cut, which only loses the tail of a
/// message whose question already fits (a name is at most 255 bytes).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct DnsUdpQueryEvent {
    /// The process sending the query.
    pub meta: EventMeta,
    /// Destination of the datagram: the `sendto` address, or the address the socket was
    /// connected to. Raw bytes in memory order, like [`ConnectEvent::daddr_v4`].
    pub daddr_v4: [u8; 4],
    /// Destination address when `is_ipv6`, raw bytes in memory order; zeroed otherwise.
    pub daddr_v6: [u8; 16],
    /// Destination port, host byte order (53 for what this event captures).
    pub dport: u16,
    /// Valid bytes in `payload`, at most [`MAX_DNS_UDP_PAYLOAD`].
    pub payload_len: u16,
    /// Selects `daddr_v6` (`true`) or `daddr_v4` (`false`).
    pub is_ipv6: bool,
    /// The first bytes of the DNS message, NUL-padded past `payload_len`.
    pub payload: [u8; MAX_DNS_UDP_PAYLOAD],
}

/// Decodes a fixed comm buffer: NUL-terminated, kernel-truncated to 15 bytes — a
/// sensor property (reported by conformance), not a schema limit. Shared by the
/// eBPF loader and the uprobes sensor, which carried identical copies before.
#[cfg(feature = "user")]
#[must_use]
pub fn comm_str(comm: &[u8; TASK_COMM_LEN]) -> std::string::String {
    let end = comm.iter().position(|&b| b == 0).unwrap_or(comm.len());
    std::string::String::from_utf8_lossy(&comm[..end]).into_owned()
}

/// Difference between the epoch clock and `CLOCK_MONOTONIC` (which the probes
/// stamp events with, `bpf_ktime_get_ns`), computed once at sensor startup so
/// normalization can turn probe timestamps into epoch nanoseconds. `0` (plus a
/// warning) if the monotonic clock cannot be read — timestamps then stay
/// monotonic-based rather than the sensor failing.
///
/// Lives here because the two sensor crates each carried a copy and the copies
/// drifted once already (unchecked vs. saturating arithmetic).
#[cfg(all(feature = "user", target_os = "linux"))]
#[must_use]
pub fn boot_epoch_offset_ns() -> u64 {
    let epoch_ns = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: plain FFI call writing into a valid stack-owned timespec.
    let ret = unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts) };
    if ret != 0 {
        tracing::warn!("clock_gettime(CLOCK_MONOTONIC) failed — timestamps stay monotonic");
        return 0;
    }
    let monotonic_ns = (ts.tv_sec as u64)
        .saturating_mul(1_000_000_000)
        .saturating_add(ts.tv_nsec as u64);
    epoch_ns.saturating_sub(monotonic_ns)
}

#[cfg(test)]
mod pending_exit_tests {
    use super::*;

    #[test]
    fn pending_exit_dispatch_requires_the_same_syscall_number() {
        let pending = encode_pending_syscall_exit(4, 45);
        assert_eq!(
            matching_pending_syscall_exit(Some(pending), Some(45)),
            Some(4)
        );
        assert_eq!(matching_pending_syscall_exit(Some(pending), Some(59)), None);
        assert_eq!(matching_pending_syscall_exit(Some(pending), None), None);
        assert_eq!(matching_pending_syscall_exit(None, Some(45)), None);
        assert_eq!(
            matching_pending_syscall_exit(Some(pending), syscall_nr_from_i32(-1)),
            None
        );
        assert_eq!(syscall_nr_from_i32(45), Some(45));
    }
}

#[cfg(test)]
mod openat2_flags_tests {
    use super::*;

    #[test]
    fn a_read_open_how_yields_the_real_flags() {
        assert_eq!(openat2_event_flags(Some(0o2)), 0o2);
        assert_eq!(openat2_event_flags(Some(0)), 0);
    }

    #[test]
    fn an_unreadable_open_how_yields_the_unread_marker_not_a_drop() {
        // #349: the flags are unknown but the event must still be emitted. The marker sits
        // outside `open(2)`'s flag range so it is not mistaken for a real flag.
        let flags = openat2_event_flags(None);
        assert_eq!(flags, i64::from(FILE_OPEN_FLAGS_UNREAD));
        assert!(flags & 0x007F_FFFF == 0, "marker overlaps a real open flag");
    }
}

#[cfg(test)]
mod rename_flags_tests {
    use super::*;

    #[test]
    fn a_rename_exchange_survives_the_mask_and_is_recognised() {
        let flags = renameat2_event_flags(u64::from(RENAME_EXCHANGE));
        assert_eq!(flags, 2);
        assert!(is_rename_exchange(flags));
    }

    #[test]
    fn the_other_defined_flags_are_kept_and_are_not_an_exchange() {
        let noreplace = renameat2_event_flags(u64::from(RENAME_NOREPLACE));
        assert_eq!(noreplace, 1);
        assert!(!is_rename_exchange(noreplace));
        let whiteout = renameat2_event_flags(u64::from(RENAME_WHITEOUT));
        assert_eq!(whiteout, 4);
        assert!(!is_rename_exchange(whiteout));
        assert!(!is_rename_exchange(0));
    }

    #[test]
    fn the_upper_half_of_the_register_and_unknown_bits_never_reach_the_event() {
        // `flags` is an `unsigned int`: bits 32..63 of the register are unspecified, and an
        // unknown low bit would make the kernel refuse the call, so neither is reported.
        let raw = 0xdead_beef_0000_0000 | u64::from(RENAME_EXCHANGE) | 0x8;
        assert_eq!(renameat2_event_flags(raw), 2);
        assert_eq!(renameat2_event_flags(0xffff_ffff_0000_0000), 0);
    }

    #[test]
    fn the_dispatch_ids_of_the_link_family_are_distinct_and_follow_prlimit() {
        let ids = [
            DISPATCH_SYMLINK,
            DISPATCH_SYMLINKAT,
            DISPATCH_LINK,
            DISPATCH_LINKAT,
        ];
        assert_eq!(ids[0], DISPATCH_PRLIMIT64 + 1);
        for (i, id) in ids.iter().enumerate() {
            assert!(!ids[..i].contains(id), "dispatch id {id} used twice");
        }
    }

    #[test]
    fn the_dispatch_ids_of_the_write_family_are_distinct_and_follow_the_links() {
        let ids = [
            DISPATCH_PWRITE64,
            DISPATCH_WRITEV,
            DISPATCH_PWRITEV,
            DISPATCH_PWRITEV2,
        ];
        assert_eq!(ids[0], DISPATCH_LINKAT + 1);
        for (i, id) in ids.iter().enumerate() {
            assert!(!ids[..i].contains(id), "dispatch id {id} used twice");
            assert_ne!(*id, DISPATCH_WRITE);
        }
    }

    #[test]
    fn a_vectored_write_sum_saturates_instead_of_wrapping() {
        assert_eq!(iov_total(0, 4096), 4096);
        assert_eq!(iov_total(4096, 4096), 8192);
        // A length the kernel would refuse (EINVAL) must not wrap the sum to a small number.
        assert_eq!(iov_total(u64::MAX - 1, 10), u64::MAX);
    }
}

#[cfg(all(test, feature = "user"))]
mod helper_tests {
    use super::*;

    #[test]
    fn comm_str_stops_at_the_nul_terminator() {
        let mut buf = [0u8; TASK_COMM_LEN];
        buf[..4].copy_from_slice(b"bash");
        assert_eq!(comm_str(&buf), "bash");
    }

    #[test]
    fn comm_str_handles_a_full_unterminated_buffer() {
        let buf = [b'x'; TASK_COMM_LEN];
        assert_eq!(comm_str(&buf), "x".repeat(TASK_COMM_LEN));
    }

    #[test]
    fn comm_str_replaces_non_utf8_instead_of_failing() {
        // A process can prctl(PR_SET_NAME) itself to arbitrary bytes.
        let mut buf = [0u8; TASK_COMM_LEN];
        buf[0] = 0xFF;
        buf[1] = b'a';
        assert_eq!(comm_str(&buf), "\u{FFFD}a");
    }
}
