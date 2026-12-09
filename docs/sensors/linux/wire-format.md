# Wire format

[`sensor-linux-wire`](../../../crates/sensors/linux/wire/src/lib.rs) defines the bytes that cross
the ring buffers between the eBPF programs and userspace. It is `no_std` so the probe crate can use
it; the `user` feature adds `std` helpers for the userspace crates.

These types are an internal ABI, not the agent's event model. Userspace converts every record
into a `schema` event ([normalization](userspace-loader.md#normalization)), and both sides must be
built from the same revision.

## Versioning: `WIRE_VERSION`

Ring-buffer items carry no header and no version. [`WIRE_VERSION`](../../../crates/sensors/linux/wire/src/lib.rs)
is a build-time tripwire instead: [`normalize/`](../../../crates/sensors/linux/userspace/src/normalize)
asserts `const _: () = assert!(wire::WIRE_VERSION == N)`, so a layout change that does not revisit
the mappings fails to compile. Bump it on any change to a struct's size, field order or meaning,
and update the assertion after checking each mapping.

The version also names the bpffs pin of `SIGNAL_TAMPER_LAST`
([`tamper_pin_path`](../../../crates/sensors/linux/userspace/src/ebpf.rs)): aya reuses an existing
pin without checking its value size, so a pin from another layout must never be picked up.

The history of what each version added is in `git log` for this file; the current layout is what
the struct definitions say.

## Layout rules

- Every struct is `#[repr(C)]`, `Copy`, and made of integers and byte arrays, so every bit pattern
  is valid. Userspace reads fixed records with `read_unaligned` after checking the length.
- **No implicit padding.** Where alignment would insert padding, an explicit field takes its place
  (`reserved`, `reserved0`, `reserved1`, or a meaningful field such as `execd` and `parent_execd`).
  Implicit padding is uninitialised memory to the verifier, and aya's `Pod` impls on the userspace
  newtypes (`PodLineage`, `PodSignal` in [`ebpf.rs`](../../../crates/sensors/linux/userspace/src/ebpf.rs))
  are only sound without it.
- Strings are fixed byte arrays plus a length. The kernel's `_str_bytes` helpers stop at NUL;
  userspace also stops at the first NUL and decodes lossily, never failing on invalid UTF-8.
- Truncation at a bound is a sensor property, not a schema limit.

## Bounds

| Constant | Value | Applies to | Why this value |
| --- | --- | --- | --- |
| `TASK_COMM_LEN` | 16 | `comm`, `pcomm` | Kernel's own size (15 bytes + NUL) |
| `MAX_PATH_LEN` | 256 | paths, image, mount source | Fits the per-CPU scratch pattern |
| `ARGV_WINDOW_BYTES` | 4096 | exec argv | Whole block when it fits, else head + tail |
| `ARGV_HEAD_BYTES` / `ARGV_TAIL_BYTES` | 3072 / 1024 | exec argv over the window | Tail defeats front padding |
| `ENV_SECURITY_NAMES` / `ENV_SLOT_COUNT` | 5 names | exec environment | The only variables the probe keeps (wire v32) |
| `ENV_SLOT_BYTES` | 256 | one captured environment entry (`NAME=value`) | NUL included; a longer entry is cut and marked |
| `MAX_XATTR_NAME_LEN` | 255 | xattr name | Kernel's `XATTR_NAME_MAX`, so no truncation case exists |
| `MAX_FS_TYPE_LEN` | 32 | mount fs type | fs type names are short |
| `MAX_MODULE_NAME_LEN` | 64 | `delete_module` name | Kernel `MODULE_NAME_LEN` is 56 |
| `MAX_DNS_QUERY_LEN` | 256 | `getaddrinfo` name | RFC 1035 name length fits |
| `MAX_DNS_ANSWERS` | 24 | `getaddrinfo` results walked | Constant loop bound for the verifier; `answers_truncated` marks more |
| `MAX_DNS_UDP_PAYLOAD` | 272 | UDP/53 datagram copy | 12-byte header + 255-byte name + type and class + 1 |
| `MAX_TLS_CAPTURE` | 256 | TLS plaintext | First bytes of each call |
| `MAX_READLINE_INPUT` | 512 | readline line | Interactive commands |
| `SET_TIME_COMPONENTS` × `SET_TIME_COMPONENT_LEN` | 8 × 32 | `inode_setattr` dentry names | Constant-bound dentry walk |
| `SIGNAL_WATCH_TOOLS_ENTRIES` | 8192 | tool watch map | Checked at compile time against the per-unit caps |

## `EventMeta`

Every record begins with [`EventMeta`](../../../crates/sensors/linux/wire/src/lib.rs):

| Field | Source | Meaning of 0 |
| --- | --- | --- |
| `pid` | `bpf_get_current_pid_tgid() >> 32` (the tgid) | |
| `ppid` | `PROC_LINEAGE[tgid].ppid` | parent unknown (forked before attach and priming missed it, or map full) |
| `uid`, `gid` | `bpf_get_current_uid_gid()` | root |
| `timestamp_ns` | `bpf_ktime_get_ns()`, monotonic since boot | userspace adds the boot-to-epoch offset |
| `comm` | `bpf_get_current_comm()` | |
| `cgroup_id` | `bpf_get_current_cgroup_id()` at probe time | helper failed |
| `process_generation` | `PROC_LINEAGE[tgid].generation` | no stamp (never a real generation) |
| `parent_generation` | `PROC_LINEAGE[tgid].parent_generation` | unknown |

The generation fields are explained in [process context](process-context.md#process-generations).

## The exec record

The exec record is the only variable-length record. The probe builds an
[`ExecRecord`](../../../crates/sensors/linux/wire/src/lib.rs) (the fixed `ExecEvent` followed by a
`windows` area of `ARGV_WINDOW_BYTES + ENV_SLOT_COUNT * ENV_SLOT_BYTES` = 5376 bytes) in per-CPU
scratch and emits only
`size_of::<ExecEvent>() + argv_head_len + argv_tail_len + env_count * ENV_SLOT_BYTES` bytes: the argv
bytes first, the environment entries right after them. A compile-time assertion pins
`offset_of!(ExecRecord, windows) == size_of::<ExecEvent>()`, which both the probe's slice and the
parser rely on.

A fixed argv area in every record would have cut the ring's capacity many times over for a
sample whose p99.9 command line is a few hundred bytes. With variable-length records the ring was
raised from 256 to 512 KiB, which holds about as many records as before. The area grew from 1 to
4 KiB in wire v29: a record costs the ring only what its command line is long, so only the rare
long ones cost more, and a burst of 4 KiB command lines fills the ring after about 115 of them
where 1 KiB ones took about 370.

```text
| ExecEvent (fixed) ........ | argv head | argv tail | env entry 0 | env entry 1 | ...
  meta, image, pcomm, ...,     argv[..h]   argv[h..]   256 bytes     256 bytes     (env_count of them)
  argv_total/head_len/tail_len,
  env_count/flags/trunc/ids
```

### Environment scan (wire v32)

`env_security` used to be read from `/proc/<pid>/environ` at drain time, which a process that has
already exited does not allow: `LD_PRELOAD=… sleep 0.3` was gone by then, so T1574.006 never fired
on Rocky 9 (agent#465). The probe now walks the environment block `mm.env_start..mm.env_end` at
`sched_process_exec`, the same moment as argv, and keeps only the variables in `ENV_SECURITY_NAMES`
(`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `LD_DEBUG_OUTPUT`, `GLIBC_TUNABLES`).

How: the block is `NAME=value\0` entries. The probe reads each entry with one bounded string copy
(`bpf_probe_read_user_str`, 1 KiB) into a per-CPU scratch and compares its first 16 bytes with each
`NAME=` as two 64-bit words. On a match the probe only notes where the entry starts. After the walk
it copies each noted entry whole (`NAME=value`) from user memory into the next 256-byte slot of the
record, in the order of `ENV_SECURITY_NAMES`; userspace drops the `NAME=` prefix, so the probe needs
no per-name length. No byte loop, no `memset`/`memcpy` call (the Debian 6.1 verifier refuses those
on a map value), and nothing else of the environment is copied out of the entry scratch. An entry
longer than 1 KiB is read in pieces, of which only the first can name a variable. A later entry for
a name replaces the one noted before it, so the slot holds the last value, which is the one glibc's
loader reads. musl reads the first, so a repeat also sets the name's bit in `env_flags`, and
userspace reports the name as set more than once.

The event says what the scan could vouch for:

| Field | Meaning |
| --- | --- |
| `env_count`, `env_ids[k]`, slot `k` | Entry `k` is that of `ENV_SECURITY_NAMES[env_ids[k]]` |
| `env_trunc` bit `k` | Entry `k` filled its 256-byte slot and was cut |
| `env_flags & ENV_FLAG_SCANNED` | The probe located and walked the block. Unset: no BTF offsets or the block could not be read, so userspace reads `/proc/<pid>/environ` as before |
| `env_flags & ENV_FLAG_INCOMPLETE` | The walk stopped before the end of the block (a read failed, or more than 128 entries): a variable may have been missed, so userspace also reads `/proc/<pid>/environ` and adds what it finds |
| `env_flags` bit `ENV_FLAG_REPEATED_SHIFT + id` (bits 3 to 7) | The block sets `ENV_SECURITY_NAMES[id]` more than once; the slot holds the last value only |

Userspace turns what the probe could not keep whole into `env_security` pairs a rule can see: a
cut value ends with `schema::ENV_VALUE_CUT`, and a repeated name gets an extra
`(name, schema::ENV_VALUE_REPEATED)` pair next to its captured value. Both start with a NUL, which
a real environment value cannot contain. `check_ld_preload_hijack` treats either as evidence on
its own, since the attacker chose to make the value unreadable.

The gate is separate from argv's (`EXEC_ENV_ENABLED`, with its own BTF offsets), so a kernel whose
BTF lacks the `mm_struct` env members keeps argv.

Verifier constraints that shaped the code (kernels 5.14 and 6.1 both load it; 6.1 is the stricter):

- The loop is bounded (128 entries): there is no `bpf_loop` before 5.17. The bound is also the
  cost. The 6.1 verifier processes about 2 900 instructions per iteration: 256 entries cost
  746 258 there, over the 700 000 ceiling that `verify_probes` enforces in CI (the kernel's own
  limit is 1 000 000), so the bound was lowered to 128.
- The verifier tracks a scalar's exact value, so a counter or bitmask that differs per path keeps
  every path of the loop alive as its own state. The scan's progress (`env_count`, the found-names
  mask, the argv offset) lives in map memory and is read back with volatile loads, which makes it an
  unknown scalar and lets the paths merge. A first version with that state in registers hit the
  1 000 000-instruction limit on 5.14 ("BPF program is too large").
- Name matching is one chain of comparisons with one result, and the copy of the entry is one
  call site, not one per name: five inlined copies cost about 8 500 verified instructions per entry
  on 6.1 and exceeded the limit.
- The copies are outside the walk. Done inside it, each of the 128 steps carried the whole copy
  path: keeping the last value that way cost 705 733 instructions on 6.1 (a first value only: 348 522),
  over the ceiling. Noting the entry's address in the walk and copying after it costs 300 162.
- The slot count is read back masked (`& 7`) right before it is used: the verifier keeps the bound
  of a spilled register but not one learned by a compare on a copy of it ("invalid access to map
  value" on 6.1 otherwise).
- The slot's address is derived from the record pointer at each use. Carried across the loop it was
  spilled to the stack and 6.1 lost its pointer type ("R1 type=scalar expected=fp, pkt, ...").

Limits, stated plainly:

- More than 128 entries (the loop bound the verifier needs) makes the scan incomplete. The `/proc`
  read that follows is the old one, and is late for a process that has already exited. A process
  that pads its environment past 128 entries and puts `LD_PRELOAD` after them is therefore missed
  when it exits at once. The event is flagged `ENV_FLAG_INCOMPLETE`, but no rule or alert uses the
  flag yet.
- A value over `255 - len("NAME=")` bytes is cut. The cut entry is kept and `env_trunc` records
  it; userspace ends it with `schema::ENV_VALUE_CUT` and `check_ld_preload_hijack` alerts on it,
  because the entries after the cut were never seen (a list of trusted paths, then the planted
  one, must not pass as trusted).
- A record with at least one of the five names is `env_count * 256` bytes larger. Most execs have
  none of them and cost nothing more than before.

Measured (Rocky 9, kernel 5.14; Debian 13.8, kernel 6.1; `env -i` with `/usr/bin/true`, so the
process is gone before userspace drains the event; 100 iterations per case with a 7 KiB environment
padded around `LD_PRELOAD`):

| Position of `LD_PRELOAD` | Rocky 9: events that reached the file / carried it | Debian 13: same |
| --- | --- | --- |
| head | 37 / 37 | 73 / 73 |
| tail | 36 / 36 | 72 / 72 |
| middle | 36 / 36 | 71 / 71 |

Every event that reached the event file carried the variable, wherever it sat. (The first number is
below 100 because of drops in the burst, not because of the scan; the earlier design that copied a
4 KiB window of the block captured the middle case on 3 events of 76 on Rocky.) Exec burst, 20 000
`/bin/true` from 4 workers, 3 rounds per arm, Rocky 9, no event file: exec ring drops 17 100 to
18 645 without the scan, 12 017 to 18 625 with it, with or without 3 KiB of extra environment. No
extra drops: the five names are rare, so most records are unchanged in size.

### Parsing it

The lengths in the record describe bytes a process chose, so userspace never trusts them.
[`parse_exec_record`](../../../crates/sensors/linux/wire/src/lib.rs) accepts exactly the shapes the
probe writes and returns [`ExecRecordError`](../../../crates/sensors/linux/wire/src/lib.rs) otherwise:

| `head` | `tail` | `total` | Meaning |
| --- | --- | --- | --- |
| 0 | 0 | any | Probe read nothing; fall back to `/proc/<pid>/cmdline` |
| `== total` | 0 | `<= 1024` | Whole block captured |
| 3072 | 1024 | `> 4096` | Head and tail captured |
| 3072 | 0 | `> 4096` | Tail read failed; head only |

Anything else is `BadLengths`; a record shorter than its fixed part is `Short`; shorter than the
fixed part plus the announced lengths is `Truncated`. A refused record is dropped and counted by
the drain (`EXEC_RECORDS_REFUSED`, the first and every thousandth logged), never read past its end.
The parser has a deterministic test suite in
[`tests/exec_record.rs`](../../../crates/sensors/linux/wire/tests/exec_record.rs) and a fuzz target,
[`exec_record_parse`](../../../tests/fuzz/fuzz_targets/exec_record_parse.rs).

How the windows become `argv` tokens is in [process context](process-context.md#argv).

## `LineageEntry`

The value type of `PROC_LINEAGE`. It is written by the kernel (fork and exec probes) and by
userspace (priming), so its layout is shared:

| Field | Meaning |
| --- | --- |
| `ppid`, `comm` | Parent tgid and parent comm at fork |
| `execd` | 1 once this process has exec'd since the fork; 1 for primed processes |
| `generation` | `bpf_ktime_get_ns()` at fork, or `starttime` with `PRIMED_GENERATION_BIT` set when primed |
| `parent_generation` | The parent's `generation` at the time of the fork |

[`PRIMED_GENERATION_BIT`](../../../crates/sensors/linux/wire/src/lib.rs) (bit 63) keeps a primed
stamp (clock ticks) from ever equalling a live one (nanoseconds since boot never reach bit 63).

## Shared helpers

- [`is_filtered_path`](../../../crates/sensors/linux/wire/src/path_filter.rs): the in-kernel path
  filter, also called by the agent's deception module to check a decoy path would be visible.
- [`comm_str`](../../../crates/sensors/linux/wire/src/lib.rs) and
  [`boot_epoch_offset_ns`](../../../crates/sensors/linux/wire/src/lib.rs): shared by `sensor-linux`
  and `sensor-linux-uprobes` so the two cannot drift. The offset is computed once at start; if
  `CLOCK_MONOTONIC` cannot be read it is 0 and timestamps stay monotonic.
- [`SIGNAL_SENDER_UNRELIABLE`](../../../crates/sensors/linux/wire/src/lib.rs): bit 31 of
  `SignalEvent::signal`, see [signals](signals.md#signal_generate).

## Changing the format

1. Edit the struct; keep explicit padding so `size_of` has no holes.
2. Bump `WIRE_VERSION` and the assertion in `normalize.rs`; revisit every mapping.
3. If the record becomes variable-length, write a parser in this crate, a robustness test and a fuzz
   target, as for the exec record.
4. Rebuild both the probes and the loader (they are always built together by `build.rs`).
