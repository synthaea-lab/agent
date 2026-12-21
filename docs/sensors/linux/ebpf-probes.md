# eBPF probes

The kernel side of the primary sensor is one Rust `no_std` crate,
[`sensor-linux-ebpf`](../../../crates/sensors/linux/ebpf/src/main.rs), compiled with aya for
`bpfel-unknown-none`. It contains every program the Linux sensors attach: raw tracepoints,
BPF-LSM hooks and uprobe handlers. The userspace crates embed the same object (see
[userspace loader](userspace-loader.md#build)).

The object's license string is `Dual MIT/GPL` ([`LICENSE`](../../../crates/sensors/linux/ebpf/src/main.rs)),
which the verifier requires for the GPL-only helpers. The crate is licensed GPL-2.0-only OR MIT;
the rest of the repository is Apache-2.0.

## Programs

| Program | Type | Attach point | Purpose |
| --- | --- | --- | --- |
| `raw_sched_process_fork` | raw tracepoint | `sched_process_fork` | Writes the child's `PROC_LINEAGE` entry |
| `raw_sched_process_exit` | raw tracepoint | `sched_process_exit` | Removes the entry |
| `raw_sched_process_exec` | raw tracepoint | `sched_process_exec` | Emits the exec record: argv windows and the allowlisted environment entries |
| `raw_sys_enter_tc` | raw tracepoint | `sys_enter` | Routes 46 syscalls to their handlers (`pwrite64` shares `write`'s); the file handlers tail-call their filter program. Attached by default ([two routers](#two-routers-tail-calls-by-default)) |
| `raw_sys_enter` | raw tracepoint | `sys_enter` | The same router with the file filters inline. Attached only when `raw_sys_enter_tc` or a filter program cannot be used |
| `raw_file_{open,delete,rename,chmod,chown,setxattr,removexattr}_filter` | raw tracepoint | none (loaded, never attached) | Path filter and ring output of one file event kind, reached through `FILE_FILTER_PROGS` |
| `raw_sys_exit` | raw tracepoint | `sys_exit` | Completes the five syscalls that need a return value |
| `raw_dns_udp_enter` | raw tracepoint | `sys_enter` | UDP/53 query capture, attached only on request |
| `raw_prlimit_enter` | raw tracepoint | `sys_enter` | `prlimit64` setting a CPU or address-space limit on a listed security tool ([#529](https://github.com/synthaea-lab/agent/issues/529)) |
| `raw_link_enter` | raw tracepoint | `sys_enter` | `symlink`, `symlinkat`, `link`, `linkat`: a new name for a file, the way a path rule is read around (wire v34) |
| `raw_writev_enter` | raw tracepoint | `sys_enter` | `writev`, `pwritev`, `pwritev2`: the write-volume event, with the sum of the first 16 `iovec` lengths (wire v34) |
| `raw_signal_generate` | raw tracepoint | `signal_generate` | Signals to listed security tools |
| `file_open` | LSM | `file_open` | Observation-only hit counter ([lsm](lsm.md)) |
| `inode_setattr` | LSM | `inode_setattr` | Caller-chosen timestamps ([lsm](lsm.md)) |
| `ssl_*`, `readline_exit`, `getaddrinfo_*` | uprobe / uretprobe | user libraries | [Uprobes](uprobes.md) |

The scheduler and syscall entry points are in [`raw.rs`](../../../crates/sensors/linux/ebpf/src/raw.rs).
The per-syscall handlers, with their maps and offsets, are grouped by domain in modules under
[`src/`](../../../crates/sensors/linux/ebpf/src/) (for example `file/`, `net/`, `cred/`, `kernel/`),
and the uprobe programs are in `uprobe/`.
[`main.rs`](../../../crates/sensors/linux/ebpf/src/main.rs) holds the maps and helpers they share,
and any handler not yet split into a module. The list of raw tracepoints userspace
attaches is [`RAW_TRACEPOINTS`](../../../crates/sensors/linux/userspace/src/ebpf.rs).

## Why raw tracepoints

Regular tracepoint attachment goes through `perf_event_open`, which `kernel.perf_event_paranoid=3`
(the Debian default on some releases) denies even to a service holding `CAP_BPF` and
`CAP_PERFMON`. Lowering the sysctl changes host-wide policy and granting `CAP_SYS_ADMIN` widens the
service's privilege, so the sensor attaches raw tracepoints instead, which use `BPF_RAW_TRACEPOINT_OPEN`.

Two consequences shape the code:

1. Raw tracepoints hand over raw arguments (`task_struct *`, `pt_regs *`), not the formatted
   tracepoint record. The structure offsets needed to read them come from the running kernel's
   BTF ([BTF-patched offsets](#btf-patched-offsets)).
2. One raw `sys_enter` router serves every syscall, instead of one tracepoint per syscall.

## The syscall router

```mermaid
sequenceDiagram
  participant K as kernel sys_enter
  participant R as raw_sys_enter
  participant D as SYSCALL_DISPATCH
  participant S as SYSCALL_ENTER_SCRATCH
  participant H as sys_enter_<name> handler
  participant P as PENDING_SYSCALL_EXIT
  K->>R: (pt_regs *, syscall id)
  R->>D: lookup id (0 = not watched)
  D-->>R: handler id
  R->>R: read 6 args from pt_regs at BTF offsets
  R->>S: zero, write synthetic record {header, id, args}
  opt accept, accept4, memfd_create, recvfrom, socket
    R->>P: insert pid_tgid -> (handler, syscall nr)
  end
  R->>H: TracePointContext over the synthetic record
```

[`raw_sys_enter`](../../../crates/sensors/linux/ebpf/src/raw.rs) looks the syscall id up in
`SYSCALL_DISPATCH`, a 1024-entry array that userspace fills from the host ABI
([`populate_dispatch`](../../../crates/sensors/linux/userspace/src/syscall.rs)). A zero entry returns
immediately, so unwatched syscalls cost one array lookup. For a watched one it reads the six
argument registers at BTF-derived `pt_regs` offsets and writes a synthetic record shaped like the
regular `syscalls:sys_enter_*` tracepoint record (an 8-byte common header, the syscall id, then the
arguments in 8-byte slots on 64-bit, 4-byte slots on i686) into a per-CPU scratch map. The existing
handlers read that record through `TracePointContext` at fixed offsets, so the `*_OFFSET` constants
next to each handler (for example `OPENAT_FILENAME_PTR_OFFSET` in `file/open.rs`) are offsets into
this synthetic record, not into a kernel structure. They do not drift with the kernel.

The handler ids are plain integers shared by three places: the `match` in `raw_sys_enter`, the
`match` in `raw_dns_udp_enter`, and [`DISPATCH_ENTRIES`](../../../crates/sensors/linux/userspace/src/syscall.rs).
The three ids the DNS capture reacts to are named constants in the wire crate
([`DISPATCH_CONNECT`, `DISPATCH_WRITE`, `DISPATCH_SENDTO`](../../../crates/sensors/linux/wire/src/lib.rs)),
so renumbering them is a compile error. `raw_prlimit_enter` reacts to one id, also a named constant,
[`DISPATCH_PRLIMIT64`](../../../crates/sensors/linux/wire/src/lib.rs); no router routes it. `raw_link_enter`
reacts to four, `DISPATCH_SYMLINK`, `DISPATCH_SYMLINKAT`, `DISPATCH_LINK` and `DISPATCH_LINKAT` (the
arguments of the four syscalls differ, so each has an id); aarch64 has no `symlink` or `link` and
routes only the `*at` pair. `raw_writev_enter` reacts to three, `DISPATCH_WRITEV`, `DISPATCH_PWRITEV` and
`DISPATCH_PWRITEV2`; `DISPATCH_PWRITE64` is routed by `raw_sys_enter` to `write`'s handler, since
`pwrite64(fd, buf, count, pos)` keeps `write`'s first three arguments in place. The others are checked by
the unit test `dispatch_actions_are_unique_and_in_range`, and the write family by
`every_write_family_syscall_is_dispatched_to_its_own_handler`.

### Two routers: tail calls by default

The router exists twice, built from one body (`sys_enter_dispatch::<TC>` in
[`raw.rs`](../../../crates/sensors/linux/ebpf/src/raw.rs)):

- `raw_sys_enter_tc` (`TC = true`). Each file handler (open, delete, rename, chmod, chown,
  setxattr, removexattr) builds its event in its scratch map, then tail-calls its slot of
  `FILE_FILTER_PROGS`, a program array of `sensor_linux_wire::file_filter::COUNT` (7) slots. The
  `raw_file_*_filter` program in that slot runs the path filter on the event and outputs it. The
  path scan is then verified once per event kind, in its own program, instead of once per verifier
  state that reaches each handler inside the router (#351).
- `raw_sys_enter` (`TC = false`), the router as it was before #351: the same handlers run the path
  filter inline.

At start, [`populate_file_filters`](../../../crates/sensors/linux/userspace/src/ebpf.rs) loads the
seven filter programs and puts each in its slot. [`attach_sys_enter`](../../../crates/sensors/linux/userspace/src/ebpf.rs)
then attaches `raw_sys_enter_tc` when every slot was filled and the kernel loads it, and logs
`sys_enter router filters file events through tail calls`. Otherwise it attaches `raw_sys_enter`.
A kernel whose JIT cannot mix tail calls with BPF-to-BPF calls (i686, arm64 before 6.0, no JIT)
refuses `raw_sys_enter_tc`; the agent logs `tail-call sys_enter router refused: keeping the inline
filters` and runs on the inline router. A filter program that fails to load also selects the
inline router.

What must stay true:

- The loaded `Ebpf` object must outlive the sensor: the kernel empties a program array when its
  last userspace handle closes. A tail call to an empty slot falls through, and the handler then
  outputs the event unfiltered. This is why the tail-call router is attached only when every slot
  was filled.
- A check added to a filter program runs only on the tail-call route. The relative sysfs read
  filter ([in-kernel filters](#in-kernel-filters)) is one: `raw_sys_enter` is too close to the
  verifier ceiling to take it, so hosts on the inline router still emit those opens.
- Both routers must pass `verify_probes` on every CI kernel. It loads each program on its own: it
  does not fill `FILE_FILTER_PROGS` or attach anything, so it does not check that a tail call
  reaches its program. The `.deb` job checks that the installed agent logs the tail-call router
  line on the runner's kernel.

### Exit pairing

Five events need the syscall's return value: `accept`/`accept4` (the peer address is written by
the kernel), `memfd_create` (the fd), `recvfrom` (the sender address and byte count) and `socket`
(the fd). The router stashes `(handler, syscall nr)` in `PENDING_SYSCALL_EXIT`, keyed by
`pid_tgid`, packed by [`encode_pending_syscall_exit`](../../../crates/sensors/linux/wire/src/lib.rs).
[`raw_sys_exit`](../../../crates/sensors/linux/ebpf/src/raw.rs) takes the entry out and dispatches
only when [`matching_pending_syscall_exit`](../../../crates/sensors/linux/wire/src/lib.rs) confirms the
exiting syscall number equals the one stored, so a stale tag from an interrupted call cannot route an
unrelated exit. On arm64 a negative `syscallno` (`NO_SYSCALL`) maps to "no match"
([`syscall_nr_from_i32`](../../../crates/sensors/linux/wire/src/lib.rs)).

`PENDING_SYSCALL_EXIT` is an LRU of 4096 entries: threads blocked in `accept()` hold an entry for as
long as they block, and an LRU keeps new inserts succeeding instead of blinding later calls. Each
handler also keeps its own per-call arguments in its own map (`ACCEPT_ARGS`, `RECVFROM_ARGS`,
`SOCKET_CREATE_ARGS` are LRUs of 1024, `MEMFD_ARGS` a hash of 1024). Two per-CPU counters record
the failure cases: `PENDING_SYSCALL_EXIT_DROPPED` (insert failed even after eviction) and
`PENDING_EXIT_MISMATCH_DROPPED`. The agent reads both every 10 s, logs each cause that grew and
reports their sum in the health beacon as `syscall_exit_dropped` (#89). An entry the LRU evicted
while its thread still blocked is not counted.

## BTF-patched offsets

The probes carry no frozen kernel structure layout and no generated vmlinux bindings. The loader
parses `/sys/kernel/btf/vmlinux` itself ([`btf.rs`](../../../crates/sensors/linux/userspace/src/btf.rs))
and writes the offsets into `#[no_mangle]` globals before load with `EbpfLoader::override_global`.

| Globals | Read from BTF | Required | When missing |
| --- | --- | --- | --- |
| `TASK_PID_OFFSET`, `TASK_TGID_OFFSET`, `TASK_COMM_OFFSET`, `BINPRM_FILENAME_OFFSET`, `SYSCALL_ARG_OFFSETS`, `SYSCALL_NR_OFFSET` | `task_struct.{pid,tgid,comm}`, `linux_binprm.filename`, `pt_regs` argument registers and syscall number (`orig_ax` on x86, `syscallno` on arm64) | yes | Sensor start fails: "could not read required fields from kernel BTF" |
| `EXEC_ARGV_ENABLED`, `TASK_MM_OFFSET`, `MM_ARG_START_OFFSET`, `MM_ARG_END_OFFSET` | `task_struct.mm`, `mm_struct.arg_start/arg_end` | no | Exec probe reads no argv; userspace falls back to `/proc` |
| `EXEC_ENV_ENABLED`, `ENV_TASK_MM_OFFSET`, `MM_ENV_START_OFFSET`, `MM_ENV_END_OFFSET` | `task_struct.mm`, `mm_struct.env_start/env_end` | no | Exec probe scans no environment; userspace falls back to `/proc/<pid>/environ` |
| `INODE_SETATTR_ENABLED`, `IATTR_*_OFFSET`, `DENTRY_PARENT_OFFSET`, `DENTRY_NAME_PTR_OFFSET` | `iattr`, `dentry.d_parent`, `dentry.d_name` + `qstr.name` | no | `inode_setattr` emits nothing |
| `OPEN_CWD_ENABLED`, `OPEN_CWD_*_OFFSET` (seven) | `task_struct.fs`, `fs_struct.{pwd,root}`, `path.{mnt,dentry}`, `dentry.d_parent`, `dentry.d_name` + `qstr.name` | no | The probe stores no working directory; a relative open is resolved from `/proc` as in wire v30 |
| `SYSFS_OPEN_ENABLED`, `SYSFS_OPEN_*_OFFSET` (seven) | `task_struct.files`, `files_struct.fdt`, `fdtable.{max_fds,fd}`, `file.f_inode`, `inode.i_sb`, `super_block.s_magic` | no | Relative sysfs reads are not filtered (`sysfs open offsets unavailable` in the log) |

The optional groups each have an `*_ENABLED` flag that stays 0 unless every member resolved, so a
kernel whose layout was not understood emits nothing rather than reading at a wrong offset. The
parser is bounds-checked, rejects bitfield or unaligned members, and looks through anonymous
structs and unions ([`member_offset`](../../../crates/sensors/linux/userspace/src/btf.rs)).

## Building events off the stack

The BPF stack is 512 bytes and an exec record alone is larger. Every event is assembled in a
one-entry `PerCpuArray` scratch map (`EXEC_SCRATCH`, `OPEN_SCRATCH`, ...), zeroed with
`write_bytes`, filled field by field, and emitted with one `RingBuf::output` copy. Two
alternatives were rejected by the verifier on pre-6.6 kernels: a struct literal on the stack leaves
padding uninitialised (and copying it to the ring reads uninitialised stack), and filling a
reserved ring slot needs a per-byte loop over `MAX_PATH_LEN` that exceeds the 1M-instruction budget.
A raw tracepoint is not preemptible on its CPU, so one scratch slot per CPU is enough.

The exec probe's environment scan is the one bounded loop that calls a helper per iteration (256
entries). Two rules came out of loading it on 5.14 and 6.1: loop state that differs per path
(a counter, a bitmask) is kept in map memory and read back with volatile loads, so the verifier sees
unknown scalars and merges the paths; and a pointer into a map value is rebuilt from the record
pointer at each use, not carried across iterations on the stack. Details and measurements in
[wire format](wire-format.md#environment-scan-wire-v32).

The router's synthetic records use the same pattern (`SYSCALL_ENTER_SCRATCH`,
`SYSCALL_EXIT_SCRATCH`): the verifier counts the whole call chain's stack, and the router's frame
plus a handler's frame exceeded 512 bytes on routes such as `openat`.

Every event starts with an `EventMeta` ([wire format](wire-format.md#eventmeta)) filled from
`bpf_get_current_pid_tgid`, `bpf_get_current_uid_gid`, `bpf_get_current_comm`,
`bpf_ktime_get_ns`, `bpf_get_current_cgroup_id`, and the lineage map
([`fill_lineage`](../../../crates/sensors/linux/ebpf/src/main.rs)).

## Maps

### Ring buffers

| Ring buffer | Size | Notes |
| --- | --- | --- |
| `EXEC_EVENTS` | 512 KiB | Variable-length records (fixed part + argv bytes + up to five 256-byte `NAME=value` environment entries) |
| `FILE_OPEN_EVENTS` | 1 MiB | systemd's device enumeration opens files under `/sys` in bursts of a few thousand, with relative paths the prefix filter cannot drop (#334); 256 KiB lost 64% of 2,000- and 3,000-open bursts. The tail-call route now drops most of them ([in-kernel filters](#in-kernel-filters)); the inline router does not, so the size stays |
| `FILE_SET_TIME_EVENTS` | 1 MiB | `tar x` / `cp -a` emit one ~400-byte event per file; 256 KiB lost most of a 3000-file unpack |
| `SIGNAL_EVENTS` | 64 KiB | Filtered to tamper-relevant targets |
| every other ring (`CONNECT_EVENTS`, ..., `NAMESPACE_EVENTS`, `TLS_CAPTURE_EVENTS`, `READLINE_EVENTS`, `DNS_QUERY_EVENTS`, `DNS_UDP_EVENTS`) | 256 KiB | One ring per event type |

One ring per event type means a burst of one type (writes during a `docker run`) cannot evict
another type (execs). The userspace drain polls all of them fairly
([drain loop](userspace-loader.md#the-drain-loop)).

### State maps

| Map | Kind, size | Written by | Purpose |
| --- | --- | --- | --- |
| `EXEC_ENV_ENTRY` | per-CPU array, 1 | exec probe | scratch for the environment scan: one 1 KiB entry plus the names found so far and the argv offset ([wire format](wire-format.md#environment-scan-wire-v32)) |
| `PROC_LINEAGE` | hash, 65 536 | fork probe, exec probe, userspace priming | pid → parent, parent comm, generation, `execd` ([process context](process-context.md#lineage)) |
| `SYSCALL_DISPATCH` | array, 1024 | userspace | syscall id → handler id |
| `PENDING_SYSCALL_EXIT` | LRU, 4096 | router | in-flight calls awaiting `sys_exit` |
| `BIND_ADDR_MAP` | hash, 4096 | `bind` handler | `(pid, fd)` → bound address, read by `listen`. Never cleaned; inserts fail silently once full |
| `DNS_UDP_FDS` | LRU, 4096 | `connect` in the DNS program | `(tgid, fd)` → destination of a socket connected to port 53 |
| `SIGNAL_WATCH_PID` | array, 1 | userspace | the agent's own pid ([signals](signals.md)) |
| `SIGNAL_WATCH_TOOLS` | hash, 8192 | userspace | tgids of listed security tools → their `SigCgt` |
| `SIGNAL_TAMPER_LAST` | array, 1, pinned | kill/tgkill handlers | last `SIGKILL` aimed at the agent |
| `RING_DROPS` | per-CPU array, one slot per ring (`sensor_linux_wire::ring`) | every probe that outputs to a ring | events lost to a full ring; read every 10 s ([userspace loader](userspace-loader.md#back-pressure-and-loss)) |
| `LSM_FILE_OPEN_HITS`, `SIGNAL_TOOL_DROPS`, `PENDING_*_DROPPED` | per-CPU array | probes | counters |

## In-kernel filters

Filtering happens before the ring buffer wherever volume would otherwise be unbounded.

| Filter | Where | Effect |
| --- | --- | --- |
| Path prefix and write intent | [`is_filtered_path`](../../../crates/sensors/linux/wire/src/path_filter.rs), every file handler: in its `raw_file_*_filter` program on the tail-call route, inline in `raw_sys_enter` otherwise | Drops `/dev/` always, except `/dev/shm/` and a keyboard's evdev node `/dev/input/event<N>` (keylogging, T1056.001); drops `/sys/` except three tamper routes (a write-intent open of a cgroup limit file or of the `AppArmor` `.remove` file, any mutation under `/sys/fs/bpf/`, #356); drops `/proc/`, `/tmp/`, `/var/tmp/`, `/dev/shm/` only for read-only opens; never drops `/proc/<pid>/root/...` or a read of a `mem` file under `/proc/` (another process's memory, read by a credential scraper, T1003.007), nor a path that can leave its prefix (a `.` or `..` segment, a repeated `/`, or a path below `/dev/fd/<n>` or `/dev/std*`, or one that fills the probe buffer, #350); never drops a write or mutation of `/dev/fd/<n>` or `/dev/std*` |
| Relative sysfs read | [`is_sysfs_relative_read`](../../../crates/sensors/linux/ebpf/src/file/open.rs), `raw_file_open_filter` only | Drops a read-only `openat(dfd, name)` whose `dfd` is on sysfs (`s_magic` is `SYSFS_MAGIC`) and whose name is one component of at most 64 bytes, not `..` ([`is_single_name_read`](../../../crates/sensors/linux/wire/src/path_filter.rs)). systemd's sd-device reads device attributes this way (#334). Any failed kernel read keeps the event. Not on the inline router |
| Agent's own pid | [`is_agent_own_pid`](../../../crates/sensors/linux/ebpf/src/mount_signal/signal.rs) in `open`, `write` and the DNS capture | The agent's spool writes would otherwise double write-ring pressure during bursts; userspace drops the rest |
| Address family | `connect`, `bind`, `sendto`, `recvfrom`, `accept` | Only `AF_INET`/`AF_INET6`; a null address (`send`, `recv`) is skipped |
| `bpf(2)` command | `sys_enter_bpf` | Only `BPF_MAP_CREATE`, `BPF_PROG_LOAD`, `BPF_PROG_ATTACH` |
| `prctl(2)` option | `sys_enter_prctl` | Only `PR_SET_SECUREBITS` and `PR_CAPBSET_DROP`; `PR_SET_NAME` runs on every thread rename |
| `prlimit64(2)` target | [`sys_enter_prlimit64`](../../../crates/sensors/linux/ebpf/src/mount_signal/rlimit.rs) | Only `RLIMIT_CPU` and `RLIMIT_AS`, a new limit set (not a read), on another process whose pid is a listed tool's (`SIGNAL_WATCH_TOOLS`, [signals](signals.md)). Userspace then drops a caller in another pid namespace than the agent's: its pid argument does not name a host pid |
| Signal target | `kill`, `tgkill`, `signal_generate` | Only the agent's pid or a listed tool ([signals](signals.md)) |
| Success only | `accept`, `socket`, `memfd_create` | A failed call has no peer or fd to report |

The path filter is conditioned on intent because `/tmp/`, `/var/tmp/` and `/dev/shm/` are
payload staging areas: a read-only open there is noise, but a write-intent open
(`O_WRONLY|O_RDWR|O_CREAT|O_TRUNC`) or any delete, rename, chmod, chown or xattr change is the
payload lifecycle. `/proc/` follows the same rule because `/proc/self/root/...` and
`/proc/self/cwd/...` reach real files; a write through any procfs alias passes, and a read passes through
`/proc/self/root` and `/proc/self/cwd` (#357). A prefix is a
spelling, not a place: `/dev/../etc/cron.d/x` is `/etc/cron.d/x`, and with a directory open as
fd 3, so is `/dev/fd/3/cron.d/x`. Before #350 such paths were dropped, writes and mutations
included. A path the prefixes would drop now passes when its spelling can leave the prefix, or
when it fills the probe's 255-byte buffer: the kernel walks the bytes the probe never read. A
write-intent open or a mutation of `/dev/fd/<n>` or `/dev/std*` itself also passes, because it
reaches the descriptor's target; reading one stays dropped. Only a segment that is exactly `.`
or `..` counts: hidden names such as `/tmp/.X11-unix/X0` stay filtered.

What the filter still cannot see:
- a read through a symlink under a filtered prefix. Any user can plant one under `/tmp`, `/var/tmp` or
  `/dev/shm`, and a read through it is dropped. The link's creation is reported, as a `FileLinkEvent`
  (the target of a credential link, [rules](../../detection/rules.md#links-and-rename-exchanges)), but a
  read of a link made before the agent started, or by a process whose `symlink` the ring dropped, is
  still invisible.
- a read of an evdev node through its `/dev/input/by-id/` or `by-path/` link: only the
  `/dev/input/event<N>` spelling passes, and the kernel resolves the link after the probe.
- a read through a procfs descriptor alias (`/proc/self/fd/3/x`, `/proc/<pid>/fd/3/x`), or through
  `/proc/<pid>/cwd/x` by a number. Telling `fd` from `/proc/self/fd/63`, which bash opens for every
  process substitution, needs the pid digit scan a second time (#357, #351). `/proc/self/root/...`
  and `/proc/self/cwd/...` are let through for a read: a few constant compares with no branch on
  the bytes (`is_proc_self_alias`). A first version with branches before the 255-step scan took
  `raw_sys_enter` from about 510 000 to 915 000 verified instructions on 6.1, over the 700 000 that
  `verify_probes` allows.

The filter takes two primitives `(flags: i64, is_mutation: bool)` rather than an enum, because an enum variant
without payload leaves its payload slot uninitialised and the verifier rejects reading it.

## Verifier constraints

These rules are not style; each one was a verifier rejection on a supported kernel.

- **No panics.** The `no_std` panic handler is an infinite loop, which the verifier rejects
  ("last insn is not an exit or jmp"). Slices are indexed with `.get()`, never `[i]`.
- **No new loops in code inlined into the file programs.** `is_filtered_path` is inlined into every
  file handler of `raw_sys_enter` and into the seven filter programs; two small slash-skipping
  loops once pushed every file program past the 1M-instruction limit on 5.15.
  Prefer a fail-open early return. Bounded loops with a constant bound are fine where needed
  (`MAX_DNS_ANSWERS`, `SET_TIME_COMPONENTS`, `TASK_COMM_LEN` copies). The one loop in the filter,
  `may_leave_its_prefix` (#350), runs only on paths the prefixes would drop, and its body has no
  branch on the bytes. A first version with an `if` per byte took `raw_sys_enter` past the limit on
  6.1 (`E2BIG`). The verifier walks what follows the loop once per way out of it, and a branch
  before the loop sends a second state through all of it, so every other test is computed
  before the loop without a branch. `raw_sys_enter`, verified instructions (`loads` where the
  kernel reports no count; the ceiling is `verify_probes`' 700k):

  | shape | 7.2 | 6.1 | 5.14 (RHEL 9.9) | 5.14 (RHEL 9.0) |
  | --- | --- | --- | --- | --- |
  | no scan (before #350) | 244,498 | 254,839 | 242,708 | loads |
  | an `if` per byte, early return | | `E2BIG` | | |
  | branchless, any segment starting with `.`, tests after the loop | 666,141 | 469,697 | 664,321 | loads |
  | the same, plus the length and alias-write tests after the loop | 695,505 | | | |
  | the same, those tests before the loop with a branch each | 688,939 | | | |
  | the same, every test before the loop and branchless | 489,405 | 579,663 | 487,591 | loads |
  | the same, exact `.` and `..` segments | 520,088 | 465,995 | 518,282 | loads |
  | main on 2026-12-03, before #481 | | 561,657 | | |
  | plus a `/mem` tail test in the `/proc/` prefix rule (#481) | | 650,067 | | |
  | plus a branchless `/dev/input/event` test before the scan (T1056.001, current) | | 590,257 | | |
  | that test as a prefix rule instead | | `E2BIG` | | |
  | a test of the pid segment after `is_proc_pid_root`'s scan instead | | 773,718 | | |
  | eight bytes per step, one `u64` load | 379,054 | refused | 373,752 | refused |
  | eight bytes per step, from byte loads | 496,702 | 558,655 | | loads |
  | any of the above run before the prefix rules | `E2BIG` | `E2BIG` | | |

  The `u64` load is refused where the path buffer is not 8-aligned on older verifiers.

  The table above measures the inline router. Both routers and the filter programs, from the
  `linux-ebpf-verify` jobs of #523 (5.15 reports no count; every program loads there):

  | program | 7.2 | 6.1 (2026 build) | 6.1 (2023 build) |
  | --- | --- | --- | --- |
  | `raw_sys_enter` | 446,520 | 586,708 | 590,257 |
  | `raw_sys_enter_tc` | 83,098 | 83,491 | 87,031 |
  | `raw_file_open_filter` | 123,159 | 86,707 | 86,736 |
  | `raw_file_rename_filter` | 63,186 | 181,001 | 181,001 |
  | each of the other five filters | 31,620 | 90,534 | 90,534 |
- **Clamp before a variable-length helper call.** User buffers (argv, TLS, DNS payloads) are read
  with one `bpf_probe_read_user_buf` into a slice whose length was clamped against the buffer size
  first, so the verifier sees an upper bound. A byte loop is never used.
- **Inline helpers shared by two programs.** `read_syscall_args` is `#[inline(always)]`: with two
  callers LLVM emitted a BPF-to-BPF call and the combined stack reached 544 bytes on 5.15. The DNS
  helpers are inlined for the same reason.
- **Separate verifier units for optional features.** The UDP/53 capture is its own program
  (`raw_dns_udp_enter`) because adding its maps and code to `raw_sys_enter` made the 5.15 verifier
  return `E2BIG`. It also keeps the cost off hosts that did not ask for it. The `prlimit64` handler
  is its own program too (`raw_prlimit_enter`, [#529](https://github.com/synthaea-lab/agent/issues/529)): inside the routers it made
  `raw_sys_enter_tc`, already at the kernel's 64 maps per program, return `E2BIG`, and added
  about 110,000 verified instructions to `raw_sys_enter` (6.6). Alone it is 920 instructions on
  6.6 and on 6.1 (Debian 12) and leaves both routers unchanged; every other syscall leaves it after one array lookup.
  The link family (`raw_link_enter`) is separate for the same reasons: it needs a ring and a scratch map of
  its own, and `raw_sys_enter_tc` has no map to spare. It filters on the new name only, as a mutation (a
  link under `/dev` is dropped, the thousands `udev` makes at boot; one under `/tmp`, `/var/tmp` or
  `/dev/shm` never is). Not yet measured on a kernel: its instruction count on 5.14, 6.1 and 7.2 is to be
  taken with `verify_probes`, like the others above.
  The vectored writes (`raw_writev_enter`) are a program of their own because summing the `iovec`
  lengths is a loop of `bpf_probe_read_user` calls, which the inline router has no verifier budget
  for. It adds no map (the `write` ring and scratch already exist). Built with the pinned nightly it is 441
  BPF instructions (`tools/check-ebpf-symbols.py --sizes`, `x86_64` and `aarch64` alike); the one extra
  `match` arm that sends `pwrite64` to `write`'s handler costs `raw_sys_enter` one instruction and
  `raw_sys_enter_tc` three (1,376 to 1,377 and 4,638 to 4,641). The verified-instruction count on a
  kernel (5.14, 6.1, 7.2) is not measured.
- **LSM return values must be provably in `[-4095, 0]`.** See [lsm](lsm.md#file_open).

## What each syscall route captures

| Event | Syscalls | Captured | Notes |
| --- | --- | --- | --- |
| `FileOpenEvent` | `openat`, `openat2`, `open` | raw path, raw flags, `dfd`, the working directory of a relative `AT_FDCWD` open (`cwd`) | The kernel does not resolve the path; `dfd` (`AT_FDCWD` for `open`) says what a relative one is relative to. For `AT_FDCWD` the probe stores the working directory at the open ([below](#working-directory-of-a-relative-open)); for a directory fd the userspace normalizer resolves it from `/proc` (a process that has exited keeps the raw path). `open` is needed for musl/busybox. `openat2` (5.6+) shares `openat`'s handler, reading its flags from the caller's `struct open_how` (#349); an unreadable `open_how` still emits, with flags unknown. Flags are masked in userspace |
| `FileWriteEvent` | `write`, `pwrite64`, `writev`, `pwritev`, `pwritev2` | fd, requested count | No path (no fd → path resolution). The vectored calls report the sum of the first 16 `iov_len`s, saturating (a lower bound for a longer array); an unreadable array reports what was summed so far, and the event still goes out. `pwrite64` is read by `write`'s handler. All five feed the same ring, so the write-volume signal of the ransomware rule counts them alike |
| `FileDeleteEvent` | `unlink`, `unlinkat` | raw path | |
| `FileRenameEvent` | `rename`, `renameat`, `renameat2` | both raw paths, both dir fds, the `renameat2` flags (wire v34) | Userspace resolves relative paths. `RENAME_EXCHANGE` swaps the two paths: both are destinations, and the schema event says so (`exchange`) |
| `FileLinkEvent` | `symlink`, `symlinkat`, `link`, `linkat` | the target (a symlink's string, or the hard link's existing file), the new name, both dir fds, the `linkat` flags | Userspace resolves the new name and a hard link's target; a symlink's target is kept as written (the kernel reads it from the link's directory). The way around a path rule: an `open` of `/tmp/x` reports `/tmp/x`, not what it points at |
| `FileChmodEvent` / `FileChownEvent` | `chmod`, `fchmodat` / `chown`, `lchown`, `fchownat` | raw path, mode / uid, gid | |
| `FileSetxattrEvent` / `FileRemovexattrEvent` | `setxattr` / `removexattr` | raw path, xattr name (not value) | |
| `ConnectEvent`, `SocketBindEvent`, `UdpSendEvent` | `connect`, `bind`, `sendto` | address, port, fd, requested size | |
| `SocketListenEvent` | `listen` | fd, backlog, address from `BIND_ADDR_MAP` | `addr_resolved: false` when no prior `bind` was seen |
| `SocketAcceptEvent`, `UdpRecvEvent`, `SocketCreateEvent` | `accept{,4}`, `recvfrom`, `socket` | peer/sender address, size, fd, domain/type/protocol | enter/exit pairs |
| `MountEvent` | `mount`, `umount2` (kernel tracepoint name `umount`) | mount point, source, fs type, read-only | |
| `SignalEvent` | `kill`, `tgkill`, `signal_generate` | target pid, signal | [signals](signals.md) |
| `KernelModuleEvent` | `init_module`, `finit_module`, `delete_module` | action, fd, name (delete only) | userspace resolves the `finit_module` fd |
| `BpfEvent`, `PrctlEvent` | `bpf`, `prctl` | command / option, arg2 | filtered in kernel |
| `RlimitEvent` | `prlimit64` | target pid, resource, new soft and hard limits | filtered in kernel, own program `raw_prlimit_enter` |
| `PtraceEvent`, `ProcessVm{Read,Write}Event`, `MemfdCreateEvent` | `ptrace`, `process_vm_readv/writev`, `memfd_create` | request, target, iovec counts and first length, memfd name/flags/fd | ptrace unfiltered |
| `IdentityChangeEvent`, `CapSetEvent`, `NamespaceEvent` | setuid family, `capset`, `setns`/`unshare` | requested ids, both capability words, flags | `capset` reads the high word unless the header is version 1 |

### Working directory of a relative open

A path opened relative to the working directory (`AT_FDCWD`, which includes `open(2)` and a bare
`openat`) is only meaningful with that directory, and the userspace normalizer needs it to give a
path-prefix rule `/etc/cron.d/x` rather than the bare `x`. Reading `/proc/<pid>/cwd` when the event is
normalized (wire v30) races the process: a shell that wrote `cron.d/x` and then ran `cd /` had the
path joined to `/`, a wrong absolute path no rule matches, and the open was lost (agent#443:
T1053.003 in 6 of 10 runs on Debian 12, 0 of 5 on Rocky 9.7).

Since wire v31 the probe reads the directory at the open, from `current->fs->pwd`, when the path is
relative, the fd is `AT_FDCWD` and the path is shorter than `OPEN_CWD_OFFSET` (128) bytes. It walks
`d_parent`/`d_name` up to the root of the filesystem, one name per slot, the directory first, into the
second half of the event's `path` buffer (`OPEN_CWD_SLOTS` = 6 slots of `OPEN_CWD_SLOT_LEN` = 21
bytes, at constant offsets: the verifier refuses a variable-offset copy into one buffer), and sets
`cwd` to `OPEN_CWD_COMPLETE` plus the number of slots. The event keeps its 336 bytes, which the
`FILE_OPEN_EVENTS` ring was sized on. The walk runs after the path filter, so a dropped open costs
nothing.

`cwd` stays 0, the slots are cleared and userspace falls back to `/proc` when the walk is not
complete: a name of 20 bytes or more, more than six directories, a directory on another mount than
the process's root (`fs->root`; its path would miss the mount point's prefix, a wrong path again), a
process with another root than the walk ends at (a chroot), a failed kernel read, or the offsets
missing from the kernel's BTF (the group above stays disabled). The root mount is not required to be
its own parent: a system booted through an initramfs keeps the `rootfs` mount above the real root,
which is why the probe compares with `fs->root` instead (the first version checked the parent and
stored nothing on Rocky 9.7). A
directory fd (`dfd` >= 0) is not covered: its directory is not the working directory.

### openat2: flags from user memory, fail-open

`openat2(dfd, path, how, size)` (5.6+) is the one open-family syscall whose flags are not a
register argument: they live in the caller's `struct open_how { __u64 flags; __u64 mode; __u64
resolve; }`. It routes to its own handler ([`sys_enter_openat2`](../../../crates/sensors/linux/ebpf/src/file/open.rs),
handler id [`DISPATCH_OPENAT2`](../../../crates/sensors/linux/wire/src/lib.rs)) that reads `dfd` and
`path` from `openat`'s slots and then reads `how->flags` from user memory with a single bounded
`bpf_probe_read_user`. `resolve` restricts how the path is walked, not what is opened, so it is not
read.

**Why it is built this way.** An `openat2` is otherwise an open the credential-read rules
(T1003.008) must see, so it produces the same `FileOpenEvent` as `openat`. The flags read can fail —
`bpf_probe_read_user` does not fault the page in the way the kernel's own copy of `how` does, so a
caller whose `how` sits on an untouched page can be read as `Err`. When it does, the event is
**still emitted** with [`FILE_OPEN_FLAGS_UNREAD`](../../../crates/sensors/linux/wire/src/lib.rs)
([`openat2_event_flags`](../../../crates/sensors/linux/wire/src/lib.rs)): the first attempt (closed
PR #361) returned early on that read and dropped the open, which would have let a zero-filled `how`
pass a credential read unseen. The marker sits just above the real `open(2)` flags and outside
`OPEN_FLAGS_MASK`, so userspace reports `flags = 0` (unknown) and no process can forge it; the path
filter treats it as not-a-read ([`is_filtered_path`](../../../crates/sensors/linux/wire/src/path_filter.rs)),
so an unknown-flags open is never dropped as a read. open and openat are unchanged.

## What is not hooked

Stated so a reader does not assume coverage:

- Writes that reach the file without a write syscall: `mmap` stores, `sendfile`, `splice`, `copy_file_range`
  and `io_uring` submissions are not in the write-volume signal. `write`, `pwrite64`, `writev`, `pwritev`
  and `pwritev2` are.
- `recvmsg`, `sendmsg`, `sendmmsg`: UDP receive/send and DNS sent through them are not seen.
- fd-only variants `fchmod`, `fchown`, `fsetxattr`, `lsetxattr`, and `move_mount`.
- `tkill` toward the agent (a thread id has nothing to compare with the watched pid); tools are
  covered by `signal_generate`.
- `io_uring` submissions do not pass through `sys_enter`. The `file_open` LSM hook fires for them
  but only counts ([lsm](lsm.md)).
- Paths longer than `MAX_PATH_LEN` (256) are truncated; relative paths are not resolved except for
  renames.

## Changing a probe

- A new syscall route needs: a handler in its domain module (for example `net/connect.rs` for
  `connect`, or a new module for a new domain), a handler id in the `raw_sys_enter` match, an
  entry in both `DISPATCH_ENTRIES` tables, a ring buffer, a wire struct, a `WIRE_VERSION` bump, a
  `normalize` function, a `RingBuffers` field and a `drain_wire` branch.
- Verify on the oldest supported verifier (the lab matrix includes 5.14 and 5.15) with
  `agent status`, which loads every raw tracepoint program without attaching it.
- Each per-handler `*_OFFSET` constant is an offset into the router's synthetic record. Keep the
  `syscalls:*` argument order when adding one.
