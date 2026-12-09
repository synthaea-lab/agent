//! `sched_process_exec`: the exec event, with the argv the probe reads at exec (#48).
//!
//! The raw tracepoint supplies `task_struct *` and `linux_binprm *`; userspace
//! provides their BTF-derived member offsets, and this helper keeps event creation
//! shared with the old formatted tracepoint implementation.

use aya_ebpf::{
    Global,
    helpers::{
        bpf_get_current_comm, bpf_probe_read_kernel, bpf_probe_read_kernel_str_bytes,
        bpf_probe_read_user_buf, bpf_probe_read_user_str_bytes,
    },
    macros::map,
    maps::{PerCpuArray, RingBuf},
};
use sensor_linux_wire::{
    ARGV_HEAD_BYTES, ARGV_TAIL_BYTES, ARGV_WINDOW_BYTES, ENV_FLAG_INCOMPLETE,
    ENV_FLAG_REPEATED_SHIFT, ENV_FLAG_SCANNED, ENV_SECURITY_NAMES, ENV_SLOT_BYTES, ENV_SLOT_COUNT,
    ExecEvent, ExecRecord, TASK_COMM_LEN,
};

use crate::PROC_LINEAGE;

/// Ring buffer shared with userspace for `exec` events. `ExecEvent` is assembled in
/// the per-CPU `EXEC_SCRATCH` entry (not on the stack — `image` is `MAX_PATH_LEN`
/// bytes) and emitted with a single `output` copy — the standard libbpf/Tetragon
/// "heap map" pattern. Filling a reserved ring-buffer slot field by field instead
/// needs per-byte loops over `MAX_PATH_LEN`, which blow the verifier's 1M-instruction
/// budget on pre-6.6 kernels (5.15, 6.1).
///
/// 512 KiB since a record carries the argv bytes it read
/// (<https://github.com/synthaea-lab/agent/issues/48>): a record is the
/// fixed `ExecEvent` plus its command line, so this holds about as many as 256 KiB of fixed
/// records did.
#[map]
static EXEC_EVENTS: RingBuf = RingBuf::with_byte_size(512 * 1024, 0);

/// Per-CPU scratch for building one `ExecRecord` off the stack (see `EXEC_EVENTS`).
#[map]
static EXEC_SCRATCH: PerCpuArray<ExecRecord> = PerCpuArray::with_max_entries(1, 0);

// argv at exec (https://github.com/synthaea-lab/agent/issues/48). Userspace sets these from the kernel's BTF (`btf.rs`,
// `ExecArgvOffsets`) and `EXEC_ARGV_ENABLED` only when all three were found; left at zero
// the probe reads no argv and userspace falls back to `/proc/<pid>/cmdline`.
#[unsafe(no_mangle)]
static EXEC_ARGV_ENABLED: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static TASK_MM_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static MM_ARG_START_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static MM_ARG_END_OFFSET: Global<u32> = Global::new(0);

// The environment scan (#465, #363): its own gate and offsets, so a kernel whose BTF lacks them
// keeps argv, and the other way round. `ENV_TASK_MM_OFFSET` is `task_struct.mm` again, read from
// the same BTF member as `TASK_MM_OFFSET` but enabled separately.
#[unsafe(no_mangle)]
static EXEC_ENV_ENABLED: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static ENV_TASK_MM_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static MM_ENV_START_OFFSET: Global<u32> = Global::new(0);
#[unsafe(no_mangle)]
static MM_ENV_END_OFFSET: Global<u32> = Global::new(0);

/// Reads the current task's argument block into `rec.windows`
/// (<https://github.com/synthaea-lab/agent/issues/48>): all of it when it
/// fits in `ARGV_WINDOW_BYTES`, else the first `ARGV_HEAD_BYTES` and the last `ARGV_TAIL_BYTES`.
/// At `sched_process_exec` the new `mm` is installed and `execve` has just copied the strings
/// onto the new stack, so `arg_start..arg_end` is this exec's argv. A failed head read leaves
/// both lengths at zero (userspace falls back to `/proc`); a failed tail read keeps the head.
/// Returns the number of argv bytes written after the fixed event, at most `ARGV_WINDOW_BYTES`.
///
/// # Safety
/// `rec` points at the per-CPU scratch entry, whose `event` the caller zeroed.
unsafe fn read_exec_argv(rec: *mut ExecRecord) -> usize {
    if EXEC_ARGV_ENABLED.load() == 0 {
        return 0;
    }
    // SAFETY: helper calls on the current task; every kernel pointer read goes through
    // `bpf_probe_read_kernel` and every user read through `bpf_probe_read_user_buf`, both of
    // which fail instead of faulting. `rec` is the caller's valid scratch entry.
    unsafe {
        let task = aya_ebpf::helpers::bpf_get_current_task() as *const u8;
        let Ok(mm) =
            bpf_probe_read_kernel(task.add(TASK_MM_OFFSET.load() as usize).cast::<*const u8>())
        else {
            return 0;
        };
        if mm.is_null() {
            return 0;
        }
        let (Ok(start), Ok(end)) = (
            bpf_probe_read_kernel(mm.add(MM_ARG_START_OFFSET.load() as usize).cast::<u64>()),
            bpf_probe_read_kernel(mm.add(MM_ARG_END_OFFSET.load() as usize).cast::<u64>()),
        ) else {
            return 0;
        };
        if end <= start {
            return 0;
        }
        let total = end - start;
        let windows = &mut (*rec).windows;
        let argv = &mut windows[..ARGV_WINDOW_BYTES];
        // Lengths are clamped before each helper call so the verifier sees an upper bound,
        // and each window is one helper call, not a byte loop (same as the DNS/TLS payloads).
        let head = if total > ARGV_WINDOW_BYTES as u64 {
            ARGV_HEAD_BYTES
        } else {
            total as usize
        };
        if head == 0
            || head > ARGV_WINDOW_BYTES
            || bpf_probe_read_user_buf(start as *const u8, &mut argv[..head]).is_err()
        {
            return 0;
        }
        (*rec).event.argv_total = if total > u64::from(u32::MAX) {
            u32::MAX
        } else {
            total as u32
        };
        (*rec).event.argv_head_len = head as u16;
        if total <= ARGV_WINDOW_BYTES as u64 {
            return head;
        }
        let tail_src = (end - ARGV_TAIL_BYTES as u64) as *const u8;
        if bpf_probe_read_user_buf(tail_src, &mut argv[ARGV_HEAD_BYTES..ARGV_WINDOW_BYTES]).is_err()
        {
            return head;
        }
        (*rec).event.argv_tail_len = ARGV_TAIL_BYTES as u16;
        ARGV_WINDOW_BYTES
    }
}

/// Bytes of one environment entry the scan reads at a time. A longer entry is read in several
/// pieces and only its first piece is compared with the names.
const ENTRY_BYTES: usize = 1024;

/// Per-CPU scratch for the environment scan (see `scan_exec_env`): one entry, 8-aligned so its
/// first two words can be compared with a name directly, and the names found so far.
///
/// The scan's progress lives in map memory (here and in the zeroed `ExecEvent`), not in registers
/// or on the stack: the verifier tracks a scalar's exact value, so a bitmask and a counter that
/// differ per path would keep every path of a 128-iteration loop alive as its own state, past its
/// million-instruction budget. Read back from a map, they are unknown scalars and the paths merge.
#[repr(C)]
struct EnvEntry {
    words: [u64; ENTRY_BYTES / 8],
    /// Bit `id` is set once `ENV_SECURITY_NAMES[id]` has an entry in the block.
    found: u32,
    /// Where the last entry for `ENV_SECURITY_NAMES[id]` starts in user memory, valid while its
    /// bit in `found` is set. The values are copied after the walk, from here (see
    /// [`emit_entries`]): a copy inside the walk costs the verifier its whole path once for each
    /// of the 128 steps.
    start: [u64; ENV_SLOT_COUNT],
    /// Argv bytes in the record: where the first value goes. Kept here and read back for each
    /// match, so the slot's address is derived from `rec` each time, not carried (spilled to the
    /// stack) across the loop, where a 6.1 verifier loses its pointer type.
    at: u32,
}

#[map]
static EXEC_ENV_ENTRY: PerCpuArray<EnvEntry> = PerCpuArray::with_max_entries(1, 0);

/// Most entries (or pieces of a long entry) the scan walks. The verifier needs a bound, and 128
/// covers the environments of real processes (a few dozen variables); a block longer than that is
/// reported as incomplete (`ENV_FLAG_INCOMPLETE`) and userspace falls back to
/// `/proc/<pid>/environ`. The bound is also the cost: the 6.1 verifier processes about 2 900
/// instructions per iteration, so 256 iterations cost 746 258 there, over the 700 000 ceiling of
/// `verify_probes`.
const MAX_ENTRIES: usize = 128;

/// A name and its `=`, as the two 64-bit words the probe compares: the bytes, and which of them
/// count (a name shorter than 16 bytes leaves the rest of the second word out of the comparison).
/// `len` is the bytes of `NAME=`, which the comparison needs to know the entry is that long.
#[derive(Clone, Copy)]
struct EnvPattern {
    w0: u64,
    m0: u64,
    w1: u64,
    m1: u64,
    /// Bytes of `NAME=`.
    len: usize,
}

const fn word(bytes: &[u8; 16], at: usize) -> u64 {
    u64::from_ne_bytes([
        bytes[at],
        bytes[at + 1],
        bytes[at + 2],
        bytes[at + 3],
        bytes[at + 4],
        bytes[at + 5],
        bytes[at + 6],
        bytes[at + 7],
    ])
}

/// The patterns of `ENV_SECURITY_NAMES`, computed at compile time from the table userspace also
/// reads, so the two cannot disagree on what an id means.
const fn env_patterns() -> [EnvPattern; ENV_SLOT_COUNT] {
    let mut out = [EnvPattern {
        w0: 0,
        m0: 0,
        w1: 0,
        m1: 0,
        len: 0,
    }; ENV_SLOT_COUNT];
    let mut i = 0;
    while i < ENV_SLOT_COUNT {
        let name = ENV_SECURITY_NAMES[i].as_bytes();
        let len = name.len() + 1;
        assert!(len <= 16, "`NAME=` must fit two 64-bit words");
        let mut bytes = [0u8; 16];
        let mut mask = [0u8; 16];
        let mut j = 0;
        while j < len {
            bytes[j] = if j < name.len() { name[j] } else { b'=' };
            mask[j] = 0xff;
            j += 1;
        }
        out[i] = EnvPattern {
            w0: word(&bytes, 0),
            m0: word(&mask, 0),
            w1: word(&bytes, 8),
            m1: word(&mask, 8),
            len,
        };
        i += 1;
    }
    out
}

const ENV_PATTERNS: [EnvPattern; ENV_SLOT_COUNT] = env_patterns();

/// Whether the entry in the scratch (`n` bytes, NUL excluded, first two words `w0` and `w1`)
/// starts with `ENV_SECURITY_NAMES[ID]` and `=`.
#[inline(always)]
fn is_name<const ID: usize>(n: usize, w0: u64, w1: u64) -> bool {
    let pat = ENV_PATTERNS[ID];
    // `n >= pat.len`: every compared byte was written by this entry's read, not left over from
    // an earlier one.
    n >= pat.len && w0 & pat.m0 == pat.w0 && w1 & pat.m1 == pat.w1
}

/// The index in `ENV_SECURITY_NAMES` of the variable the entry sets, `ENV_SLOT_COUNT` when it is
/// none of them. One chain of comparisons and one result, so the verifier sees a single join
/// point after it, not one path per combination of names.
#[inline(always)]
fn env_name_id(n: usize, w0: u64, w1: u64) -> usize {
    if is_name::<0>(n, w0, w1) {
        0
    } else if is_name::<1>(n, w0, w1) {
        1
    } else if is_name::<2>(n, w0, w1) {
        2
    } else if is_name::<3>(n, w0, w1) {
        3
    } else if is_name::<4>(n, w0, w1) {
        4
    } else {
        ENV_SLOT_COUNT
    }
}

/// Notes that the entry at `p` (`NAME=value`) sets variable `id`. A later entry for the same
/// name replaces it, so the value kept is the last, which is the one glibc's loader uses (musl
/// uses the first). The loaders disagree, so a repeat also sets the name's
/// `ENV_FLAG_REPEATED_SHIFT` bit and userspace reports the name as set more than once. Nothing is
/// copied here: see [`emit_entries`].
///
/// # Safety
/// `rec` and `entry` are the caller's valid scratch entries.
#[inline(always)]
unsafe fn note_entry(entry: *mut EnvEntry, rec: *mut ExecRecord, p: u64, id: usize) {
    // SAFETY: `rec` and `entry` are valid for the whole call; volatile accesses keep the
    // progress in memory (see [`EnvEntry`]).
    unsafe {
        if id >= ENV_SLOT_COUNT {
            return;
        }
        let found = core::ptr::read_volatile(&raw const (*entry).found);
        let repeated = ((found >> id) & 1) as u8;
        let flags = core::ptr::read_volatile(&raw const (*rec).event.env_flags);
        core::ptr::write_volatile(
            &raw mut (*rec).event.env_flags,
            flags | (repeated << (ENV_FLAG_REPEATED_SHIFT + id as u32)),
        );
        core::ptr::write_volatile(&raw mut (*entry).start[id], p);
        core::ptr::write_volatile(&raw mut (*entry).found, found | (1 << id));
    }
}

/// Copies the entries `note_entry` found, whole (`NAME=value`), from user memory into the slots
/// after the argv bytes (`entry.at`), one slot each in the order of `ENV_SECURITY_NAMES`, and
/// records their ids, the cut marks and the count as the event's own fields. Userspace drops the
/// `NAME=` prefix; the probe needs no per-name length. A failed read marks the scan incomplete.
///
/// # Safety
/// `rec` and `entry` are the caller's valid scratch entries and `entry.at <= ARGV_WINDOW_BYTES`.
#[inline(always)]
unsafe fn emit_entries(entry: *mut EnvEntry, rec: *mut ExecRecord) {
    // SAFETY: as in `note_entry`; the slot bound is checked by `get_mut`.
    unsafe {
        let found = core::ptr::read_volatile(&raw const (*entry).found);
        let at = core::ptr::read_volatile(&raw const (*entry).at) as usize;
        if at > ARGV_WINDOW_BYTES {
            return;
        }
        let mut id = 0usize;
        while id < ENV_SLOT_COUNT {
            if found & (1 << id) != 0 {
                // Masked before anything spills it: the verifier keeps the bound of a spilled
                // register but not one learned by a compare on a copy of it.
                let count =
                    usize::from(core::ptr::read_volatile(&raw const (*rec).event.env_count)) & 7;
                // The compiler cannot see that `count` is below the slot count: without this
                // bound the indexing below keeps a panic path, which has no exit instruction.
                if count >= ENV_SLOT_COUNT {
                    return;
                }
                let off = at + count * ENV_SLOT_BYTES;
                let windows = &mut (*rec).windows;
                let Some(dst) = windows.get_mut(off..off + ENV_SLOT_BYTES) else {
                    fail_env_scan(rec);
                    return;
                };
                let p = core::ptr::read_volatile(&raw const (*entry).start[id]);
                let Ok(entry_bytes) = bpf_probe_read_user_str_bytes(p as *const u8, dst) else {
                    fail_env_scan(rec);
                    return;
                };
                if entry_bytes.len() >= ENV_SLOT_BYTES - 1 {
                    let trunc = core::ptr::read_volatile(&raw const (*rec).event.env_trunc);
                    core::ptr::write_volatile(
                        &raw mut (*rec).event.env_trunc,
                        trunc | (1 << count),
                    );
                }
                core::ptr::write_volatile(&raw mut (*rec).event.env_ids[count], id as u8);
                core::ptr::write_volatile(&raw mut (*rec).event.env_count, (count + 1) as u8);
            }
            id += 1;
        }
    }
}

/// Marks the scan as unable to vouch for the whole block (`ENV_FLAG_INCOMPLETE`).
///
/// # Safety
/// `rec` is the caller's valid scratch entry.
#[inline(always)]
unsafe fn fail_env_scan(rec: *mut ExecRecord) {
    // SAFETY: `rec` is valid; the volatile access keeps the flags in memory (see [`EnvEntry`]).
    unsafe {
        let flags = core::ptr::read_volatile(&raw const (*rec).event.env_flags);
        core::ptr::write_volatile(&raw mut (*rec).event.env_flags, flags | ENV_FLAG_INCOMPLETE);
    }
}

/// Scans the current task's environment block at exec time (#465, #363) and writes the values of
/// the variables in `ENV_SECURITY_NAMES` into `rec.windows`, one `ENV_SLOT_BYTES` slot each, right
/// after the `at` argv bytes. Userspace used to read `/proc/<pid>/environ` when it drained the
/// event, after a short-lived process (`LD_PRELOAD=... /bin/true`) had exited.
///
/// The block is `NAME=value\0` entries. Each is read with one bounded string copy into a scratch
/// and its first 16 bytes compared with the names as two words; nothing else of the environment
/// is copied out. The walk only notes where the entries for the
/// variables start; each value is copied from user memory into its slot by a second string copy
/// after the walk, because inside it the copy costs the verifier its path once per step. An
/// entry longer than `ENTRY_BYTES` is read in pieces, of which only the first can name a variable.
/// If the loop bound or a failed read stops the scan, the event says so (`ENV_FLAG_INCOMPLETE`).
/// Returns the number of value bytes written at `at`.
///
/// # Safety
/// `rec` points at the per-CPU scratch entry, whose `event` the caller zeroed.
unsafe fn scan_exec_env(rec: *mut ExecRecord, at: usize) -> usize {
    if EXEC_ENV_ENABLED.load() == 0 || at > ARGV_WINDOW_BYTES {
        return 0;
    }
    // SAFETY: as in `read_exec_argv`: kernel reads through `bpf_probe_read_kernel`, user reads
    // through the bounded `bpf_probe_read_user_*` helpers, all failing instead of faulting.
    unsafe {
        let task = aya_ebpf::helpers::bpf_get_current_task() as *const u8;
        let Ok(mm) = bpf_probe_read_kernel(
            task.add(ENV_TASK_MM_OFFSET.load() as usize)
                .cast::<*const u8>(),
        ) else {
            return 0;
        };
        if mm.is_null() {
            return 0;
        }
        let (Ok(start), Ok(end)) = (
            bpf_probe_read_kernel(mm.add(MM_ENV_START_OFFSET.load() as usize).cast::<u64>()),
            bpf_probe_read_kernel(mm.add(MM_ENV_END_OFFSET.load() as usize).cast::<u64>()),
        ) else {
            return 0;
        };
        let Some(entry) = EXEC_ENV_ENTRY.get_ptr_mut(0) else {
            return 0;
        };
        (*rec).event.env_flags = ENV_FLAG_SCANNED;
        core::ptr::write_volatile(&raw mut (*entry).found, 0);
        core::ptr::write_volatile(&raw mut (*entry).at, at as u32);
        let buf = core::slice::from_raw_parts_mut(entry.cast::<u8>(), ENTRY_BYTES);
        let mut p = start;
        let mut at_start = true;
        let mut done = false;
        let mut i = 0usize;
        while i < MAX_ENTRIES {
            i += 1;
            if p >= end {
                done = true;
                break;
            }
            let Ok(chunk) = bpf_probe_read_user_str_bytes(p as *const u8, buf) else {
                break;
            };
            let n = chunk.len();
            if at_start {
                let words = entry.cast::<u64>();
                let id = env_name_id(n, *words, *words.add(1));
                if id < ENV_SLOT_COUNT {
                    note_entry(entry, rec, p, id);
                }
            }
            if n >= ENTRY_BYTES - 1 {
                // The piece filled the scratch: the entry goes on after it.
                p += n as u64;
                at_start = false;
            } else {
                p += n as u64 + 1;
                at_start = true;
            }
        }
        if !done {
            fail_env_scan(rec);
        }
        emit_entries(entry, rec);
        let count = usize::from(core::ptr::read_volatile(&raw const (*rec).event.env_count));
        if count > ENV_SLOT_COUNT {
            return 0;
        }
        count * ENV_SLOT_BYTES
    }
}

pub(crate) fn record_sched_process_exec(pid: u32, filename_ptr: *const u8) -> u32 {
    let tgid = pid;

    let Ok(comm) = bpf_get_current_comm() else {
        return 1;
    };
    let uid_gid = aya_ebpf::helpers::bpf_get_current_uid_gid();
    let timestamp_ns = unsafe { aya_ebpf::helpers::bpf_ktime_get_ns() };

    // Assemble the event in per-CPU scratch, not on the stack and not field by
    // field in a reserved ring-buffer slot (that needs per-byte loops over
    // MAX_PATH_LEN, which blow the verifier's 1M-instruction budget on pre-6.6
    // kernels). One `output` copy emits it. argv is read here at exec time through
    // BTF-derived offsets (https://github.com/synthaea-lab/agent/issues/48); without them userspace reads `/proc/<pid>/cmdline`.
    let Some(rec) = EXEC_SCRATCH.get_ptr_mut(0) else {
        return 1;
    };
    // SAFETY: `rec` is this CPU's per-CPU scratch slot and the lineage lookups are map
    // pointers (crate-level Safety section). `filename_ptr` is the kernel's `bprm->filename`,
    // read only through `bpf_probe_read_kernel_str_bytes` into the bounded `image` field; a
    // failed read leaves `image_len` at 0.
    unsafe {
        // Only the fixed part is zeroed: argv bytes past the lengths read below are never
        // emitted, so stale scratch bytes cannot reach userspace.
        let e: *mut ExecEvent = &raw mut (*rec).event;
        core::ptr::write_bytes(e, 0, 1);

        (*e).meta.pid = tgid;
        (*e).meta.uid = uid_gid as u32;
        (*e).meta.gid = (uid_gid >> 32) as u32;
        (*e).meta.timestamp_ns = timestamp_ns;
        (*e).meta.ppid = 0;
        (*e).meta.cgroup_id = aya_ebpf::helpers::bpf_get_current_cgroup_id();
        let mut i = 0usize;
        while i < TASK_COMM_LEN {
            (*e).meta.comm[i] = comm[i];
            i += 1;
        }
        // Parent identity from the fork-lineage map.
        if let Some(l) = PROC_LINEAGE.get(&tgid) {
            (*e).meta.ppid = l.ppid;
            (*e).meta.process_generation = l.generation;
            (*e).meta.parent_generation = l.parent_generation;
            let mut i = 0usize;
            while i < TASK_COMM_LEN {
                (*e).pcomm[i] = l.comm[i];
                i += 1;
            }
            // The parent's own parent and its stamp, and whether the parent has exec'd, for
            // a parent that forked and never exec'd (#784): one more lookup, the parent's
            // entry. Only when that entry is the incarnation this child was forked from: if
            // the parent exited and its pid was reused, the entry describes someone else
            // and its forker would be lent to the child. Left zero otherwise.
            if let Some(parent) = PROC_LINEAGE.get(&l.ppid)
                && parent.generation == l.parent_generation
            {
                (*e).grandparent_pid = parent.ppid;
                (*e).grandparent_generation = parent.parent_generation;
                (*e).parent_execd = parent.execd;
            }
        }
        // This process has exec'd: its children can no longer be told it runs its forker's
        // image. After the reads above, so the event describes the state before this exec.
        if let Some(own) = PROC_LINEAGE.get_ptr_mut(&tgid) {
            (*own).execd = 1;
        }

        // Authoritative image path: the tracepoint's own `filename` field (the
        // kernel's resolved `bprm->filename`), never argv[0]. One bounded
        // `…_str_bytes` copy into the scratch entry.
        if let Ok(s) = bpf_probe_read_kernel_str_bytes(filename_ptr, &mut (*e).image) {
            (*e).image_len = s.len() as u16;
        }

        let argv_len = read_exec_argv(rec);
        let env_len = scan_exec_env(rec, argv_len);
        // A variable-length record: the fixed event, the argv bytes read and the environment
        // values kept, no more. The bounds are re-checked here so the verifier sees the emitted
        // size is at most the scratch entry.
        if argv_len > ARGV_WINDOW_BYTES
            || env_len > ENV_SLOT_COUNT * ENV_SLOT_BYTES
            || argv_len + env_len > ARGV_WINDOW_BYTES + ENV_SLOT_COUNT * ENV_SLOT_BYTES
        {
            return 1;
        }
        // SAFETY: `ExecRecord` is `repr(C)` with `event` first and `windows` right after it, so
        // the first `size_of::<ExecEvent>() + argv_len + env_len` bytes (both bounded above) lie
        // inside the scratch entry; the argv windows were written at `[0..argv_len)` and the
        // environment values at `[argv_len..argv_len + env_len)`.
        let bytes = core::slice::from_raw_parts(
            rec.cast::<u8>(),
            core::mem::size_of::<ExecEvent>() + argv_len + env_len,
        );
        if EXEC_EVENTS.output::<[u8]>(bytes, 0).is_err() {
            crate::count_ring_drop(sensor_linux_wire::ring::EXEC);
            return 1;
        }
    }

    0
}
