//! What the `sched_process_fork` probe writes to `PROC_LINEAGE` (#372), and which entry the
//! `sched_process_exit` probe removes (#376).
//!
//! The map is keyed by process id (the tgid), and every reader looks it up by a tgid: the
//! probes by `bpf_get_current_pid_tgid() >> 32`, userspace priming by `/proc/<pid>/stat`.
//! The tracepoint fires for every `clone`, threads included, and hands over two `task_struct`s
//! whose `pid` is a thread id. Deciding here, from plain ids, keeps the probe a sequence of reads
//! and lets the host test the rule.

/// A task's ids as the kernel keeps them (`task_struct.pid`/`tgid`, initial pid namespace).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TaskIds {
    /// The thread id.
    pub pid: u32,
    /// The id of the process the thread belongs to.
    pub tgid: u32,
}

/// A new process's lineage entry, as the fork probe stores it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ForkedProcess {
    /// The new process's id, the key of its `PROC_LINEAGE` entry.
    pub pid: u32,
    /// The forking process's id (its tgid), never the id of the thread that called `fork`.
    pub ppid: u32,
}

/// The entry a `sched_process_fork` records, from the forking task and the new one.
///
/// `None` for a new thread (`CLONE_THREAD`: its pid is not its tgid): it joins a process that
/// already has an entry, and an entry under a thread id would name no process. A process forked
/// by any thread of its parent gets the parent's tgid as `ppid`, the id that `/proc/<pid>/stat`
/// priming and every lookup use.
#[inline(always)]
#[must_use]
pub const fn forked_process(parent: TaskIds, child: TaskIds) -> Option<ForkedProcess> {
    if child.pid != child.tgid {
        return None;
    }
    Some(ForkedProcess {
        pid: child.tgid,
        ppid: parent.tgid,
    })
}

/// The `PROC_LINEAGE` key a `sched_process_exit` removes, from the exiting thread and the
/// thread group's `signal->live` count, `None` to keep the entry.
///
/// The tracepoint fires once per exiting thread, after `do_exit` has decremented `live` (5.10
/// to 7.x), so the entry goes with the last thread of the process, whichever thread that is.
/// Removing it when the leader thread exits instead (before #376) lost the lineage of a process
/// that lives on: `de_thread` makes the old leader exit before a non-leader `execve` takes over
/// its id, and a leader can `pthread_exit` while workers keep running and forking.
///
/// `live` is `None` when the probe could not read it. The leader's exit then removes the entry,
/// as before #376: `PROC_LINEAGE` is a plain hash map, and an entry never removed would stay
/// until the map is full, when every new process gets `ppid = 0`.
#[inline(always)]
#[must_use]
pub const fn exited_process(exiting: TaskIds, live: Option<i32>) -> Option<u32> {
    let group_dead = match live {
        Some(live) => live <= 0,
        None => exiting.pid == exiting.tgid,
    };
    if group_dead { Some(exiting.tgid) } else { None }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAIN_THREAD: TaskIds = TaskIds {
        pid: 100,
        tgid: 100,
    };
    const SECONDARY_THREAD: TaskIds = TaskIds {
        pid: 105,
        tgid: 100,
    };
    const NEW_PROCESS: TaskIds = TaskIds {
        pid: 200,
        tgid: 200,
    };

    #[test]
    fn a_fork_by_the_main_thread_records_the_parent_process() {
        assert_eq!(
            forked_process(MAIN_THREAD, NEW_PROCESS),
            Some(ForkedProcess {
                pid: 200,
                ppid: 100
            })
        );
    }

    #[test]
    fn a_fork_by_a_secondary_thread_records_the_parent_process_not_the_thread() {
        assert_eq!(
            forked_process(SECONDARY_THREAD, NEW_PROCESS),
            Some(ForkedProcess {
                pid: 200,
                ppid: 100
            })
        );
    }

    #[test]
    fn a_new_thread_records_nothing() {
        let new_thread = TaskIds {
            pid: 201,
            tgid: 100,
        };
        assert_eq!(forked_process(MAIN_THREAD, new_thread), None);
        assert_eq!(forked_process(SECONDARY_THREAD, new_thread), None);
    }

    #[test]
    fn the_last_thread_to_exit_removes_the_process_entry() {
        assert_eq!(exited_process(MAIN_THREAD, Some(0)), Some(100));
    }

    #[test]
    fn the_leader_exiting_while_a_thread_lives_keeps_the_entry() {
        // `de_thread` before a non-leader `execve`, or a leader's `pthread_exit` (#376).
        assert_eq!(exited_process(MAIN_THREAD, Some(1)), None);
    }

    #[test]
    fn a_secondary_thread_exiting_last_removes_the_process_entry() {
        // After the leader's `pthread_exit`, the last worker ends the process.
        assert_eq!(exited_process(SECONDARY_THREAD, Some(0)), Some(100));
    }

    #[test]
    fn a_secondary_thread_exiting_while_others_live_keeps_the_entry() {
        assert_eq!(exited_process(SECONDARY_THREAD, Some(2)), None);
    }

    #[test]
    fn an_unread_live_count_falls_back_to_the_leader_exit() {
        assert_eq!(exited_process(MAIN_THREAD, None), Some(100));
        assert_eq!(exited_process(SECONDARY_THREAD, None), None);
    }
}
