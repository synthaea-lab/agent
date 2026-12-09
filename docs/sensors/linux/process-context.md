# Process context

Every Linux event names a process: pid, parent, user, comm, container, and, for execs, the image,
argv, the parent's image and a few environment variables. This page explains where each comes
from, what can make it unknown, and how the sensor avoids reporting a wrong value instead of an
unknown one. That rule (unknown, never guessed) runs through all of it.

## Lineage

`ppid` cannot be read from `task_struct.real_parent` without a frozen structure layout, so the
sensor tracks forks itself in the `PROC_LINEAGE` map
([`PROC_LINEAGE`](../../../crates/sensors/linux/ebpf/src/main.rs), value
[`LineageEntry`](../../../crates/sensors/linux/wire/src/lib.rs)):

- [`raw_sched_process_fork`](../../../crates/sensors/linux/ebpf/src/raw.rs) inserts the child with
  the parent's tgid and comm, a fresh `generation`, the parent's generation, and `execd = 0`. The
  tracepoint fires for every `clone`: a new thread gets no entry, and a fork by a secondary thread
  records the parent's tgid, not that thread's id
  ([`forked_process`](../../../crates/sensors/linux/wire/src/lineage.rs), #372). The comm is the
  forking thread's, which a thread renamed with `prctl(PR_SET_NAME)` may not share with its process.
- [`raw_sched_process_exit`](../../../crates/sensors/linux/ebpf/src/raw.rs) removes it when the
  last thread of the process exits: `signal->live` is 0 once `do_exit` has counted that thread
  out ([`exited_process`](../../../crates/sensors/linux/wire/src/lineage.rs), #376). The leader
  thread's exit alone keeps the entry, since the process lives on after a non-leader `execve`
  (`de_thread` makes the old leader exit first) or a leader's `pthread_exit`. If `live` cannot be
  read, the leader's exit removes the entry, so the map stays bounded.
- [`record_sched_process_exec`](../../../crates/sensors/linux/ebpf/src/exec.rs) sets `execd = 1` on
  the process's own entry, after reading the entries it reports.
- At start, [`prime_proc_lineage`](../../../crates/sensors/linux/userspace/src/ebpf.rs) inserts
  every process already running, from `/proc/<pid>/stat`, in two passes so each entry can name
  its parent's generation whatever order `/proc` lists them in.

Every probe copies `ppid` and the generations into `EventMeta`
([`fill_lineage`](../../../crates/sensors/linux/ebpf/src/main.rs)). A miss leaves them 0, which
the schema carries as unknown. The map holds 65 536 entries; under a fork bomb new entries fail and
those processes report `ppid = 0`.

## Process generations

A pid is reused; a `(pid, generation)` pair is not. `generation` is `bpf_ktime_get_ns()` taken at
the fork, which every incarnation of a pid goes through, so two events with the same pid and
generation are the same process. A process primed from `/proc` never went through the sensor's fork
probe; its generation is its `starttime` with bit 63 set
([`PRIMED_GENERATION_BIT`](../../../crates/sensors/linux/wire/src/lib.rs),
[`primed_generation`](../../../crates/sensors/linux/userspace/src/proc.rs)), which a live stamp never
reaches. An unreadable `starttime` gives 0 ("no stamp").

`parent_generation` is the parent's stamp as the fork recorded it, so a lookup keyed on `ppid` can
tell whether the parent pid has since been reused. Equality is the only meaning a generation has;
it is not a start time for display.

## Exec events

The exec probe fires at `sched_process_exec`, after the new image is installed. It reports:

- **Image**: `linux_binprm.filename`, read in the probe. This is the path the kernel loaded, not
  `argv[0]`, which the caller sets freely (`execve("/tmp/x", {"/usr/bin/sshd"}, ...)`).
- **Parent comm**: from the process's lineage entry.
- **Grandparent**: from the parent's lineage entry, only when that entry's `generation` equals the
  child's `parent_generation`. If the parent exited and its pid was reused, the entry describes
  another process and is not used. `parent_execd` says whether the parent has exec'd since its own
  fork.
- **argv**: two windows of the argument block, see below.

### argv

Reading `/proc/<pid>/cmdline` when the record is drained misses short-lived processes: a lab
measurement found `systemctl` and `sudo` empty 86-99 % of the time on an idle host, and most short
commands empty under CPU load, because they exit before the drain. Those are exactly the
administrative commands rules care about. A `/proc` read is also not exec-time: a process can
rewrite its argument region before it.

So the probe reads the argument block itself, using `task->mm->arg_start..arg_end` at BTF-derived
offsets ([`read_exec_argv`](../../../crates/sensors/linux/ebpf/src/exec.rs)):

- the whole block when it is at most 4096 bytes;
- otherwise the first 3,072 bytes and the last 1,024. The tail exists so padding placed in front of a
  payload at the end of the command line does not hide it. A payload in the middle of a padded
  block is still omitted; the omitted count is the signal for that case.

Each window is one clamped `bpf_probe_read_user_buf`. The pages were just written by `execve`, so
they are expected to be resident; a failed head read reports nothing (fallback to `/proc`), a
failed tail read keeps the head.

Userspace ([`exec_argv`](../../../crates/sensors/linux/userspace/src/proc.rs)) builds tokens by
splitting the windows on NUL:

- A token cut by a window edge is kept with the bytes that were read (the last token of the head
  and the first token of the tail). Dropping it would turn `bash -c "<long script>"` into
  `bash -c`.
- The head and the tail stay separate tokens, never fused.
- No marker such as `[... N bytes omitted ...]` is written into `cmdline`: a process could write the
  same text into its own arguments. The loss is carried by two fields instead.

| Situation | `argv` | `cmdline_truncated` | `argv_omitted_bytes` |
| --- | --- | --- | --- |
| Probe read, block ≤ 4096 B | whole block | false | `Some(0)` |
| Probe read, block > 4096 B | head + tail | true | `Some(total - 4096)` |
| Head read, tail read failed | head | true | `Some(total - head)` |
| No probe read, process alive | from `/proc` | true only if the 32 KiB budget cut it | `Some(0)`, or `None` if cut |
| No probe read, process gone | empty | false | `None` |

`None` means the sensor saw nothing to measure against; a consumer must not read it as complete.
A block over the window is never completed from `/proc`, for the exec-time reason above.
`normalize::exec` applies the 32 KiB `schema::ARGV_CAPTURE_BUDGET` to every exec; the `/proc` read
stops one byte past it so the cut is detectable without copying a 2 MiB padded argv.

### Environment

The probe walks the environment block at `sched_process_exec` and keeps the values of
`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `LD_DEBUG_OUTPUT` and `GLIBC_TUNABLES` when present (see
[wire-format.md](wire-format.md#environment-scan-wire-v32)); nothing else of the environment leaves
the probe. [`exec_env_security`](../../../crates/sensors/linux/userspace/src/proc.rs) turns them
into `env_security`. Before wire v32 this was a `/proc/<pid>/environ` read at drain time, which a
process that had already exited could not satisfy
([`read_proc_environ_security`](../../../crates/sensors/linux/userspace/src/proc.rs) is now only the
fallback, for a kernel without the BTF offsets, and the complement for a scan the probe could not
finish). Only an environment of more than 128 entries, in a process that exits at once, can still
miss a variable. A value the probe could not keep whole is reported rather than dropped: a value
longer than its slot ends with `schema::ENV_VALUE_CUT`, and a name set more than once (glibc loads
the last, musl the first, the probe keeps the first) gets a `schema::ENV_VALUE_REPEATED` pair.
`check_ld_preload_hijack` judges every `LD_PRELOAD` and `LD_AUDIT` pair, reads each value the way
the loader does (`:` and space separators, `..` resolved, a relative path never trusted, a bare
name trusted only while `LD_LIBRARY_PATH` stays inside the trust set) and alerts on the two
markers.

### Parent image and command line

The probe knows the parent's comm but not its path, and comm is whatever the process named itself.
[`ParentImages`](../../../crates/sensors/linux/userspace/src/parent_image.rs) remembers
`(pid, generation) → image` from every exec event and fills `parent_image_path` on a child's exec
with what its parent was running. The exec's command line is kept beside the image, cut to
`PARENT_CMDLINE_CACHE_BYTES` (1 KiB, so the cap bounds the cache to about 32 MiB), and fills
`parent_cmdline` the same way; an empty one (the drain lost the `/proc` race) gives `None`.

- A parent whose generation is unknown on either side, or differs from the recorded one, resolves
  to `None`.
- A parent that forked and never exec'd (a subshell, a pipeline stage) runs its forker's image.
  For it, the probe's grandparent fields are used: the forker's recorded image answers only if the
  parent never exec'd (`parent_execd == 0`) and the forker's image was already in place when the
  parent forked (the image's exec time is stored and compared with the parent's fork time). One
  case it cannot see: a subshell that did exec, if that exec event was lost.
- Processes running at start are primed from `/proc/<pid>/exe` and `/proc/<pid>/cmdline`
  ([`read_proc_images`](../../../crates/sensors/linux/userspace/src/proc.rs)).
- There is no exit event on this path, so entries are replaced or evicted. At the cap
  ([`IMAGE_CACHE_CAP`](../../../crates/sensors/linux/userspace/src/parent_image.rs), 32 768) a batch
  is evicted, preferring processes that no longer exist (asked of `/proc`) over the least recently
  used live ones. Live evictions are the real loss: they are warned about at most once a minute and
  published as [`ParentImageEvictions`](../../../crates/sensors/linux/userspace/src/parent_image.rs)
  for the agent's health beacon.

## Containers

The probe captures `bpf_get_current_cgroup_id()` while the process is still in the syscall.
Userspace maps that id to a container id by finding the cgroupfs directory with the same inode
under `/sys/fs/cgroup` ([`container_id_from_cgroupfs`](../../../crates/sensors/linux/container/src/lib.rs))
and matching a container id in its path ([`extract_container_id`](../../../crates/sensors/linux/container/src/lib.rs)):

- a 64-hex-character segment (`/docker/<id>`, cgroup v1 naming);
- `docker-<id>.scope`, `cri-containerd-<id>.scope`, or podman's `libpod-<id>.scope` (podman puts
  processes in a `container` child cgroup of the scope; the match looks at every segment).

A container's cgroup directory lives as long as the container, so this does not race a
short-lived process the way a `/proc/<pid>/cgroup` read did. Results are cached per cgroup id
([`CgroupIdCache`](../../../crates/sensors/linux/container/src/lib.rs), 4096 entries, FIFO).
The walk is bounded to depth 12.

Image and name come from Docker: on the first sighting of a container id, a background task asks
`/var/run/docker.sock` for `GET /containers/<id>/json` with a 500 ms timeout
([`lookup`](../../../crates/sensors/linux/container/src/docker.rs)). The event that triggered it goes
out with the id only; later events carry the image and name. Any failure (no Docker, containerd
only, permission, timeout) leaves them `None`. That cache is not bounded; the number of containers
over a host's uptime is expected to stay small.

Limits: cgroup v2 only (`bpf_get_current_cgroup_id` reads the v2 hierarchy); Kubernetes pod and
namespace context is not extracted; rootless podman and the podman socket are not covered.

## Other per-event context

- **Rename** events carry `executable_path` from `/proc/<pid>/exe` at drain time, so a rule can
  check the binary behind a name-based exclusion (`sed -i`, `perl -i`). `None` if the process is gone.
- **`finit_module`** events carry the module file path from `/proc/<pid>/fd/<fd>`; `None` if the fd
  was closed.
- **Signal** events name the target's image and unit when the target is a listed tool, captured at
  scan time because a killed target is gone by drain time ([signals](signals.md)).
