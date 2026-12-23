# ETW sensor: identity, paths and derived events

The raw ETW records carry a pid, a timestamp and a few provider fields. Everything else an event carries (image path, command line, user, incarnation stamp, container, normalized paths) is added by the [ETW sensor](etw.md) on the consumer thread, from caches and Win32 queries. This page explains each of those, and the derived events that need state across records: mark-of-the-web, BITS jobs, remote threads and LSASS access.

The rule for all of it: **every Win32 call is best-effort.** A failure degrades one field and the event is still emitted ([`winapi.rs`](../../../crates/sensors/windows/etw/src/winapi.rs)).

## Event metadata

[`SharedState::meta`](../../../crates/sensors/windows/etw/src/sensor.rs) builds the `EventMeta` of every ETW event:

| Field | Source | When it is unknown |
| --- | --- | --- |
| `pid` | record header or a payload field, depending on the provider | 0 |
| `ppid` | `ProcessStart` only, the record header's creator (see [Parent PID spoofing](#parent-pid-spoofing)); other events pass 0 | 0 |
| `comm` | basename of the pid store's image path, or a live lookup | event dropped for network events with no resolvable process |
| `user` | the process token: SID and integrity level ([`read_process_user`](../../../crates/sensors/windows/etw/src/winapi.rs)) | `User::Unknown`. The agent runs as SYSTEM, so it never falls back to its own token. |
| `process_generation` | the kernel's process sequence number | `None` (consumers read it as "cannot tell") |
| `parent_process_generation` | same, for the parent | `None` |
| `container` | server silo, named by the Host Compute Service | `None` for a host process or an unknown silo |

`read_process_user` opens the process and its token on every call. It runs on the consumer thread for each emitted event.

## The pid store

[`PidCache`](../../../crates/sensors/windows/etw/src/pid_cache.rs) maps pid to (image path, sequence number, server silo). It is a local copy of the `store::BoundedMap` design (sensor crates cannot depend on `store`): a `HashMap` plus a use counter, with the least-recently-used eighth evicted when the 16,384-entry cap is hit, and evictions counted. The count rides the health beacon as `etw_pid_cache_evicted`, with the silo directory's (`etw_silo_evicted`), the mark queue's (`etw_marks_dropped`) and the quarantine dedup's (`etw_quarantine_unremembered`), through [`EtwShedding`](../../../crates/sensors/windows/etw/src/shed.rs) (#178).

- **Seeded** before the trace starts from a Toolhelp snapshot ([`seed_pid_store`](../../../crates/sensors/windows/etw/src/sensor.rs)), so events from already-running processes resolve and parent exclusions apply to them. Each process is kept under its full image path, read live with `QueryFullProcessImageNameW` and normalized ([`seeded_image_path`](../../../crates/sensors/windows/etw/src/sensor.rs)); the snapshot's bare file name is kept only for a process that cannot be opened. A child started later names its parent by this value (`parent_image_path`), and the rules' trusted-path gates need a path: when the seed kept names alone, every service host started before the agent read as untrusted, and three `CompatTelRunner.exe` children of one `svchost.exe` met SELF-SPAWN's strict threshold (Windows 11 lab, 2026-12-16 and 2026-12-23).
- **Filled** by every `ProcessStart`. An unknown image (`<unknown>`) is never cached as a path, because a hit would suppress later live lookups; the silo is still recorded.
- **Pruned** on `ProcessEnd`. This explicit removal is what handles pid reuse. The LRU cap is only a backstop for lost `ProcessEnd` records, which ETW does drop under buffer pressure.
- **Live fallback.** When a network event arrives before the process's start was handled, [`comm_for`](../../../crates/sensors/windows/etw/src/sensor.rs) resolves the pid with `QueryFullProcessImageNameW` ([`resolve_pid_live`](../../../crates/sensors/windows/etw/src/winapi.rs)) and inserts it.
- **Token user.** An event's user is read from the live process's token ([`read_process_user`](../../../crates/sensors/windows/etw/src/winapi.rs)) and remembered in the store once a read succeeds ([`user_or_read`](../../../crates/sensors/windows/etw/src/pid_cache.rs)). ETW delivers records after the fact, so a short-lived process can be gone by the time its file record is handled; read then, its user was `Unknown` and rules that need a Windows user skipped the record (a `cmd.exe` writing an alternate data stream lost its T1564.004 alert in 4 lab runs of 23, Windows 11, 2026-12-02). A primary token's user does not change, so the first successful read holds for the process's life. A failed read is not remembered, and a reused pid starts a new entry without one.
- **Membership is a filter.** Kernel-File and image-load events are only emitted for pids in the store. Activity by pids that never appear there (kernel threads, the System process) is dropped.

### Incarnation stamps

`ProcessStart` v4 and later carries `ProcessSequenceNumber` and `ParentProcessSequenceNumber`, a per-boot unique id for each process. The exec event takes both from the record, so the parent stamp is the one the kernel recorded at that creation, not whatever process holds `ppid` in the store by then. Processes that predate the trace are read with `NtQueryInformationProcess` class 92 ([`read_process_sequence_number`](../../../crates/sensors/windows/etw/src/winapi.rs)). An older record version, an unreadable process or a 0 value leaves the stamp `None`. Unlike Linux, the value survives an agent restart.

## Parent PID spoofing

A `ProcessStart` record carries the parent in two independent places, and they only
agree for an ordinary process:

- `ParentProcessID`, a payload field copied from the new process's `EPROCESS`. A child
  created with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` sets this to any process it has a
  handle to, so it is attacker-controlled (MITRE T1134.004, Parent PID Spoofing: a
  payload reparented to `explorer.exe` or a signed service breaks lineage detection and
  inherits that process's token and context).
- the record **header**, which the kernel stamps with the process that actually issued
  the creation. The attribute cannot change it.

So the header is the trustworthy parent. [`ParentLineage::resolve`](../../../crates/sensors/windows/etw/src/kernel_process.rs)
reconciles the two: `meta.ppid` is attributed to the header creator (keeping lineage
correct), and a `ParentProcessID` that disagrees with it is carried on the exec event as
[`ExecEvent::spoofed_parent_pid`](../../../crates/schema/src/process.rs). A claim is only
flagged when both pids are known (non-zero) and differ — a zero on either side is a
record the sensor could not read, not an evasion.

### Why it is built this way

The detection itself is a rule, not sensor logic:
[`check_parent_pid_spoof`](../../../crates/rules/src/stateless/privilege_escalation.rs)
raises T1134.004 off the `spoofed_parent_pid` the exec event carries. The sensor's job is
to surface the mismatch (which only the ETW record header can prove); deciding on it
belongs in the rules tier with every other technique, fed by the event. An ordinary
process never has a `spoofed_parent_pid`, so it never fires.

#### Why legitimate reparenting is excluded by the true creator's image

Legitimate flows produce the very same claimed-vs-creator mismatch an attacker's spoof
does — the mismatch alone cannot tell them apart. Two were observed in the benign corpus
on Windows:

- a Windows/Defender platform update has Defender's engine, `MsMpEng.exe` (running from
  `C:\ProgramData\Microsoft\Windows Defender\Platform\<version>\`), reparent
  `MpSigStub.exe` and the other platform binaries under the new version directory;
- UAC elevation has the AppInfo service — hosted by `svchost.exe` in `System32`, with
  `consent.exe` as the consent UI — create the elevated process with
  `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` set to the requester, so the elevated app shows
  up as a child of the app that asked for elevation.

What separates these from an evasion is **who the kernel named as the true creator**. In a
legitimate reparent it is a trusted Windows service at a system path; in a spoof it is the
attacker's own process. So
[`RuleState::check_parent_pid_spoof`](../../../crates/rules/src/state.rs) suppresses the
alert only when the true creator's image (`meta.ppid`, surfaced as
[`ExecEvent::parent_image_path`](../../../crates/schema/src/process.rs) — the sensor's read
of the header creator, see [`remember_process`](../../../crates/sensors/windows/etw/src/providers.rs))
is one of those services *and* sits at a trusted system path
([`is_legitimate_reparenting_service`](../../../crates/rules/src/stateless/privilege_escalation.rs),
gated on `policy::name_exclusion_applies`).

This is anti-spoof: the exclusion keys on the kernel-recorded creator, which the
`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` attribute cannot forge, never on the spoofable
claim — and the trusted-path gate means a `MsMpEng.exe` copied into a user directory, or
any untrusted creator, still raises T1134.004. An unknown creator image is **not** trusted
(unlike a masquerade check, trust here suppresses a detection, so the absence of evidence
must not buy it). The `ppid-spoof` scenario, whose creator is the attacker's process at an
untrusted path, still fires. This closes [#91](https://github.com/synthaea-lab/agent/issues/91).

## Command line

`ProcessStart` does not carry the command line. [`read_process_cmdline`](../../../crates/sensors/windows/etw/src/winapi.rs) reads it from the target: `NtQueryInformationProcess` for the PEB address, then `ReadProcessMemory` along `PEB -> ProcessParameters -> CommandLine` using x64 offsets. The read fails for protected processes, processes that already exited, and WOW64 processes whose layout does not match. The command line is unbounded on the agent side; `CreateProcess` itself caps it at 32,766 UTF-16 units, so `cmdline_truncated` is always false.

A read can also succeed and return nothing: an empty buffer, or only NUL characters. In the lab (2026-11-29) a `net1.exe localgroup Administrators ... /add` came back as 64 NUL characters once in nine runs, and the rule that reads that command line missed it. A read with no visible character is treated as no answer ([`CommandLine::choose`](../../../crates/sensors/windows/etw/src/kernel_process.rs)), so the creation record below is used instead.

A process that exits before its `ProcessStart` is handled cannot be read any more. In the lab a `reg.exe save HKLM\SYSTEM ...` that lived about 15 ms was reported with `C:\Windows\System32\reg.exe` as its command line (1 of 24 short-lived processes), and the command-line rule missed it. A second source covers that case: the classic kernel "Process" class writes the command line into the record of the creation itself. [`creation_cmdline_provider`](../../../crates/sensors/windows/etw/src/providers.rs) reads its Start records (opcode 1) on a session of its own and puts `ProcessId` and `CommandLine` in [`CreationCmdlines`](../../../crates/sensors/windows/etw/src/creation_cmdlines.rs). [`CommandLine::choose`](../../../crates/sensors/windows/etw/src/kernel_process.rs) then picks the source for each process start:

1. the PEB read, when it succeeds. Nothing else is consulted.
2. otherwise the creation record, taken out of the store through [`OnDemandCmdlines::cmdline_of`](../../../crates/sensors/windows/etw/src/creation_cmdlines.rs): if the record is not there yet, the creation session is flushed and the start waits for it, up to 50 ms.
3. otherwise the image path, never a placeholder.

`EtwShedding::cmdlines_from_creation` counts the starts the second source rescued and `cmdlines_lost` those that ended on the image path. Both ride the health beacon, as `etw_cmdlines_from_creation` and `etw_cmdlines_lost`, with the creation records the store dropped at its cap (`etw_creation_cmdlines_shed`). Only `etw_cmdlines_lost` is a loss: such a start is reported, but a rule that reads the command line cannot judge it. The other two give it its scale and its cause.

The store pairs a record with a start by pid and by time: the two records share no other identifier, so the record stamped closest to the start is taken, and only within 100 ms of it. A record leaves the store when it is taken, when Kernel-Process reports the end of its process, or once it is 10 s old, and the store holds at most 2,048 of them (the oldest is dropped, counted in `creation_cmdlines_shed`, `etw_creation_cmdlines_shed` on the beacon). A reused pid therefore does not get the previous process's command line unless it is reused within those 100 ms and its own record is missing.

### Why it is built this way

- **A second session, not a replacement.** The classic "Process" class is a system-logger provider: it is switched on by a flag of the session, and `ferrisetw` does not enable manifest providers on such a session, so it cannot join the session the other 14 providers share. It cannot replace Kernel-Process either, which is what carries the full image path, the incarnation stamps, the session id, the image loads and the silo events. And the PEB read stays first because it is what the sensor has run on so far, and it needs no second session to be alive.
- **An improvement, never a requirement.** Windows allows few system-logger sessions at a time and before Windows 8 only one, shared by the host. When the session cannot start, the sensor logs one warning and runs on the PEB read alone. Before Windows 8 it gives the shared "NT Kernel Logger" back at once rather than hold a session that is not under its prefix.
- **A flush on demand, then a short wait, on the failure path only.** A session delivers its buffers when they fill or on a timer, one second with `ferrisetw`'s defaults (it cannot be set lower), and the creation session fills its buffers slowly. In the lab (Windows 11, 2026-11-28) the record of a process reached the store 1.34 s, 1.00 s and 0.99 s after the process exited, so waiting alone rescues nothing within a bound the consumer thread can afford. A start whose PEB read failed and whose record is missing therefore asks ETW to flush the creation session ([`flush_session`](../../../crates/sensors/windows/etw/src/etw_sessions.rs): `ControlTraceW` with `EVENT_TRACE_CONTROL_FLUSH`, by session name) and then waits on a condition variable, up to 50 ms (`CREATION_CMDLINE_WAIT`). This is the one place where the consumer thread, which delivers every record of the main session, can block. **What the bound rests on**: after a flush the record arrived in 0.2 to 1.4 ms (same lab, 50 probes on an idle machine), so 50 ms has a wide margin. The exception is the first record of a session that has just started, about 250 ms in every run: a process that starts and exits in the agent's first moments can still lose its command line, and is counted. Not measured under load. The real-session test `process_creation` uses the same function and the same bound on 20 processes in a row, and fails with the measured delay when the bound is too tight.
- **At most one flush per 10 ms** (`MIN_FLUSH_INTERVAL`, provisional). A flush delivers every record written so far, so the failed reads of one burst need one flush, not one each. A failed read inside the interval only waits; if its process was created after the last flush, its record is late and the start is counted lost. A flush that fails is logged once and the start still waits, which is the behaviour without a flush.
- **What is still lost.** A start whose PEB read fails and whose creation record is not delivered within the wait, is dropped by ETW, is shed at the cap or is stamped more than 100 ms away from it keeps the image path and is counted in `cmdlines_lost`. If the creation session is stopped from outside, nothing restarts it: the liveness canary watches the main session only. The signs are one "could not be flushed" warning and, on the health beacon, `etw_cmdlines_lost` growing while `etw_cmdlines_from_creation` stays flat, and each failed read then costs the full wait. The field names `ProcessId` and `CommandLine`, the opcode and the 100 ms pairing were confirmed on Windows 11 on 2026-11-28; a record that does not decode on another build is reported once in the log.

## Image file identity

For the T1204.002 gate, the exec event carries `image_file_id`, the `"{volume serial:016x}:{file id:032x}"` text form built by [`identity_token`](../../../crates/sensors/windows/etw/src/lib.rs). It is captured in the `ProcessStart` callback with one open (shared for delete, so it cannot block a rename) and one `FileIdInfo` query ([`image_file_id`](../../../crates/sensors/windows/etw/src/winapi.rs)). The enrichment worker later compares it with the file it hashed, which catches a dropper that renames itself and puts another file at its path.

It is captured only for `X:\...` paths ([`image_identity_is_capturable`](../../../crates/sensors/windows/etw/src/lib.rs)). A UNC, `\\?\` or `\Device\` path would make the open a network round trip on the consumer thread, and a dead SMB server would stall all process telemetry. No identity is recorded for those, and the gate then fails closed (the alert is raised). A mapped network drive letter cannot be told apart from a local one and is not excluded.

The agent's enrichment code writes the same format; a Windows test in the agent pins the two together. The remaining race (rename-and-replace faster than ETW delivery) is tracked in [#46](https://github.com/synthaea-lab/agent/issues/46).

## File creates

Kernel-File EID 12 (`Create`) is the one source of file events: every open with a creating or writing disposition becomes a `FileOpen`, and a read-only open (`FILE_OPEN`) is dropped. EID 26 (`DeletePath`) is read only for [mark-of-the-web](#mark-of-the-web) removal.

### Why it is built this way

EID 30 (`CreateNewFile`) is not subscribed. The kernel raises it *in addition to* the EID 12 of the same open whenever the file or stream is new, and that EID 12 already has a creating disposition. Forwarding both reported every new file twice: on Windows 11 (2026-12-02) one `cmd /c type payload.txt > invoice.txt:evil` raised two identical T1564.004 alerts, and every file rule counted new files double. Dropping the subscription also removes one event per new file from the session.

## Paths

[`SharedState::normalize_path`](../../../crates/sensors/windows/etw/src/sensor.rs) runs two steps.

1. **Device to drive letter.** [`normalize_nt_path`](../../../crates/sensors/windows/etw/src/normalize.rs) does a longest-prefix match of `\Device\HarddiskVolumeN` against a map built from `QueryDosDeviceW` ([`build_volume_map`](../../../crates/sensors/windows/etw/src/winapi.rs)). A miss refreshes the map once (a newly mounted VHDX) and retries. A device still unknown keeps its raw path.
2. **8.3 expansion.** Kernel-File reports one file under both its short (`JIHAIR~1`) and long names, so string joins downstream would see two files. [`long_path::expand`](../../../crates/sensors/windows/etw/src/long_path.rs) rewrites short components with `GetLongPathNameW`. To stay cheap on the consumer thread it only touches local drive-letter paths containing `~`, caches each parent directory's expansion ([`LongPathCache`](../../../crates/sensors/windows/etw/src/long_path.rs), cleared when full), and keeps an alternate-data-stream suffix intact. Unresolvable paths (already deleted, access denied) stay raw, so consumers must still tolerate a mismatch.

## Containers

Process-isolated Windows containers run in a *server silo* on the host kernel, so the session already sees their processes. [`silo.rs`](../../../crates/sensors/windows/etw/src/silo.rs) adds the attribution in three steps, each degrading to `container: None`:

1. **pid to silo** at `ProcessStart` ([`read_server_silo_id`](../../../crates/sensors/windows/etw/src/winapi.rs), `ProcessMembershipInformation`). A process already gone takes its parent's silo ([`exec_silo`](../../../crates/sensors/windows/etw/src/silo.rs)): a child is created in its parent's silo and cannot leave it. 0 is the host. On builds without the query (before Windows 11 22H2 / Server 2025) the first "invalid info class" answer disables it for the run.
2. **silo to container id** on the `silo-resolver` thread ([`run_resolver`](../../../crates/sensors/windows/etw/src/silo.rs)). It lists compute systems through [`Hcs`](../../../crates/sensors/windows/etw/src/hcs.rs) and probes up to four processes per container until one is found in a silo ([`match_containers`](../../../crates/sensors/windows/etw/src/silo.rs)). The probe checks the image name too, so a pid from a Hyper-V container's own kernel cannot claim an unrelated host process. A silo claimed by two containers stays unmapped. Until resolved, events carry the provisional id `silo:<n>`, so they still say "containerized". Unresolved silos ask again after 10 s.
3. **Teardown.** A Kernel-Process silo create/terminate record (EIDs 23-26) forgets the mapping, since silo ids are reused. A resolver pass that overlaps a forget discards what it found ([`resolved_since`](../../../crates/sensors/windows/etw/src/silo.rs)).

`computecore.dll` is loaded from System32 on first use only, so a host without it (or without containers) never needs it. HCS calls time out after 5 s; a hung service delays attribution, never an event. Hyper-V-isolated containers have their own kernel and are invisible to this sensor by design.

Status: built and unit-tested, lab validation tracked in [#39](https://github.com/synthaea-lab/agent/issues/39).

## Mark-of-the-web

A browser, mail client or archiver writes a `Zone.Identifier` alternate data stream next to a download. It is the Windows counterpart of macOS's quarantine attribute, and both become `FileQuarantineEvent`.

```mermaid
sequenceDiagram
    participant K as Kernel-File callback
    participant Q as MarkQueue (256)
    participant W as zone-identifier-reader
    participant S as EventSink
    K->>K: create on X:\d\a.exe:Zone.Identifier
    K->>S: FileOpen (stream path)
    K->>Q: try_send(MarkWrite) or drop+count
    Q->>W: MarkWrite
    W->>W: read stream (max 8 KiB), parse
    W->>W: QuarantineDedup (external, not seen in 5 s)
    W->>S: FileQuarantine
```

- The read-back happens on a worker ([`run_mark_reader`](../../../crates/sensors/windows/etw/src/zone_identifier.rs)), never on the consumer thread.
- [`parse`](../../../crates/sensors/windows/etw/src/zone_identifier.rs) reads the `[ZoneTransfer]` INI section, accepts UTF-16LE or UTF-8, and never fails. Stream content is attacker-controlled, and the URLs end up in alert text, so control characters, line separators and bidi controls are percent-encoded. Values are capped at 2,048 characters.
- Only external marks are reported ([`is_external`](../../../crates/sensors/windows/etw/src/zone_identifier.rs)): an unknown zone counts as external, since something wrote the stream.
- One write produces two or three Kernel-File records. [`QuarantineDedup`](../../../crates/sensors/windows/etw/src/zone_identifier.rs) remembers a mark only once it is reported, keyed by the case-folded host path and a keyed digest of the stream content. A local-zone write therefore never hides a later internet download of the same path, and an empty read that raced the writer does not hide the complete read that follows. The digest key is random per instance so a stream author cannot craft a collision. At worst a duplicate is reported, never a lost mark.
- Deleting the stream (`Unblock-File`, Explorer's "Unblock") is reported as a `FileDelete` of the stream path ([`mark_removal`](../../../crates/sensors/windows/etw/src/zone_identifier.rs)), T1553.005.

## BITS jobs

The BITS service does the download itself, so its network activity is attributed to `svchost`. The Bits-Client provider ties the job back to its client. Not every record carries what the event needs:

| EID | Meaning | Client pid | URL / local path |
| --- | --- | --- | --- |
| 16403 | file added to a job | yes | yes |
| 4 | job completed | no | no |
| 5 | job cancelled | yes | no |
| 61 | transfer error | no | URL only |

[`BitsJobs`](../../../crates/sensors/windows/etw/src/bits.rs) remembers each job's files from their 16403 records and turns a completion or cancellation into one `BitsJob` event per file, each attributed to the client that added it. Files from Microsoft update hosts are never remembered ([`is_microsoft_update_url`](../../../crates/sensors/windows/etw/src/bits.rs)). The host list ([`MICROSOFT_UPDATE_HOSTS`](../../../crates/sensors/windows/etw/src/bits.rs)) is deliberately narrow: BITS follows redirects, and broad domains have user-content subdomains. A host with any character outside `[A-Za-z0-9.-]` never matches, and the URL authority ends at `\` as WinHTTP parses it. The job owner is not a filter: a SYSTEM-owned job to an unknown host is what a SYSTEM-level implant looks like. Local paths are rewritten into exec-path form ([`local_path_for_join`](../../../crates/sensors/windows/etw/src/bits.rs)) so the T1197 join can match.

## Remote threads

Kernel-Process EID 3 (`ThreadStart`) gives the creator (header pid) and the owner (`ProcessID` field). [`forward_remote_thread`](../../../crates/sensors/windows/etw/src/providers.rs) reports a thread started in another user process as `RemoteThreadEvent`, the native equivalent of Sysmon event 8. Most cross-process starts are benign and are dropped before an event is built:

- a thread started by its own process, or by the kernel (pid 0 or 4);
- **the initial thread of a new process**, which its creator starts as part of creating it. [`ThreadOrigins`](../../../crates/sensors/windows/etw/src/cross_process.rs) pairs it with the `ProcessStart`, whichever arrives first. A start is remembered for 60 s, and the first cross-process thread of that pid inside the window is the initial one; later ones are remote. A thread that arrives before its owner's start counts as initial only once, and only if the owner did not exist before the window (pid store, then process creation time). A process that predates the trace has no initial thread to excuse.

What is left is deduplicated per (creator, owner, 64 KiB start-address bucket) per minute and budgeted at 32 per creator per 10 s ([`admit_remote_thread`](../../../crates/sensors/windows/etw/src/cross_process.rs)). A thread into LSASS is never dropped by the budget. The start address is the user-mode `Win32StartAddr` when present ([`start_address`](../../../crates/sensors/windows/etw/src/cross_process.rs)); it is chosen by the creator and is not resolved to a module.

The event carries the creator's full image path ([`full_image_path`](../../../crates/sensors/windows/etw/src/providers.rs), as for LSASS access below), so a rule can tell `csrss.exe` at its system path, started before the agent, from a creator that only took its name.

Known gap: a process started within the last minute whose `ProcessStart` was lost, and which was also evicted from the pid store, excuses one injected thread.

## LSASS access

Kernel-Audit-API-Calls EID 5 (`PsOpenProcess`) gives the caller (header pid), `TargetProcessId`, `DesiredAccess` and `ReturnCode`. An idle host produces hundreds of opens per second, so [`audit_api_provider`](../../../crates/sensors/windows/etw/src/providers.rs) filters on the target first. It keeps only opens that ([`lsass_open_is_reported`](../../../crates/sensors/windows/etw/src/cross_process.rs)):

- target the tracked LSASS;
- come from another user process (not LSASS, not the kernel);
- ask for a right that reaches memory, as passed and before generic mapping ([`reaches_memory`](../../../crates/sensors/windows/etw/src/cross_process.rs)): VM read/write/operation, create thread, duplicate handle, create process (clone and read the clone), or `GENERIC_READ`/`GENERIC_WRITE`/`GENERIC_ALL`/`MAXIMUM_ALLOWED`.

Denied opens are kept with their status. The event carries the caller's full image path ([`full_image_path`](../../../crates/sensors/windows/etw/src/providers.rs)), never the bare file name from the startup seed, since a renamed dumper controls its file name. An identical (caller, mask, status) is reported once per minute.

**Which process is LSASS.** Anyone can start a copy of `System32\lsass.exe`, and a copy that took the tracked pid and then exited would blind this provider until reboot. [`is_system_lsass`](../../../crates/sensors/windows/etw/src/cross_process.rs) requires the image at `%SystemRoot%\System32\lsass.exe`, session 0, and `%SystemRoot%\System32\wininit.exe` as the parent. [`LsassTracker`](../../../crates/sensors/windows/etw/src/cross_process.rs) takes a pid only while the slot is empty, a copy can neither take nor clear it, and the end of the tracked LSASS triggers a new lookup ([`find_lsass`](../../../crates/sensors/windows/etw/src/sensor.rs)).

Not visible to either filter: a handle to LSASS duplicated from another process, injection that starts no thread, and kernel-mode activity. Tracked in [#32](https://github.com/synthaea-lab/agent/issues/32).
