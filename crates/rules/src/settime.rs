//! The Linux T1070.006 requests waiting for their process's exec, and the queue they wait in.
//!
//! Whether a time request is an initramfs build's `cp -p` or a package manager's child is read
//! from the writer's exec, and that exec can reach the rules after the request: on Debian 12 a
//! `mkinitramfs` run had its `cp` time requests arrive up to ~1500 events before their execs (lab,
//! 2026-12-03), so T1070.006 fired 7–28 times per run although the build's tree was known. A
//! request whose writer has no exec on record yet is queued here and judged by
//! [`crate::RuleState::take_due_set_times`] once the stream clock (the latest timestamp of any
//! event the sink handled) is [`SET_TIME_DEFER_NS`] past it. Same scheme and bound as the identity
//! requests of [`crate::privesc`]: the delay is a bound on the exec's latency, measured only by
//! the lab run above; a host where no event at all arrives does not advance the clock; requests
//! still queued at shutdown are not judged. A full queue hands its oldest request over to be
//! judged at once rather than dropping it: losing a timestomp alert to a flood is the failure this
//! must not have.
//!
//! The shadow-file reads of CREDENTIAL-READ wait in the same kind of queue
//! ([`ExecWaitQueue`], see [`crate::RuleState::take_due_shadow_reads`]), for the same race.

use std::collections::VecDeque;

use schema::{FileOpenEvent, FileRenameEvent, FileSetTimeEvent};

/// How long past a request the stream clock must be before it is judged (5 s, as the identity
/// requests').
pub(crate) const SET_TIME_DEFER_NS: u64 = 5_000_000_000;

/// Requests waiting to be judged; past it, the oldest is judged at once.
pub(crate) const SET_TIME_PENDING_CAP: usize = 4096;

/// An event that can wait in an [`ExecWaitQueue`]: it says when it happened.
pub(crate) trait Stamped {
    fn timestamp_ns(&self) -> u64;
}

impl Stamped for FileSetTimeEvent {
    fn timestamp_ns(&self) -> u64 {
        self.meta.timestamp_ns
    }
}

impl Stamped for FileOpenEvent {
    fn timestamp_ns(&self) -> u64 {
        self.meta.timestamp_ns
    }
}

impl Stamped for FileRenameEvent {
    fn timestamp_ns(&self) -> u64 {
        self.meta.timestamp_ns
    }
}

/// The T1070.006 requests waiting for their writer's exec.
pub(crate) type SetTimeQueue = ExecWaitQueue<FileSetTimeEvent>;

/// Events waiting until the stream clock is [`SET_TIME_DEFER_NS`] past them, bounded by
/// [`SET_TIME_PENDING_CAP`]: past it, the oldest is handed over to be judged at once.
pub(crate) struct ExecWaitQueue<E> {
    pending: VecDeque<E>,
    /// Events pushed out of a full queue, judged on the next [`Self::take_due`].
    overflow: Vec<E>,
    clock_ns: u64,
}

impl<E> Default for ExecWaitQueue<E> {
    fn default() -> Self {
        Self {
            pending: VecDeque::new(),
            overflow: Vec::new(),
            clock_ns: 0,
        }
    }
}

impl<E: Stamped> ExecWaitQueue<E> {
    /// Moves the stream clock.
    pub(crate) fn advance_clock(&mut self, timestamp_ns: u64) {
        self.clock_ns = self.clock_ns.max(timestamp_ns);
    }

    /// Queues `event` until its process's exec has had time to arrive.
    pub(crate) fn push(&mut self, event: E) {
        self.advance_clock(event.timestamp_ns());
        if self.pending.len() >= SET_TIME_PENDING_CAP
            && let Some(oldest) = self.pending.pop_front()
        {
            self.overflow.push(oldest);
        }
        self.pending.push_back(event);
    }

    /// The events to judge now: those pushed out of a full queue, then those the clock is
    /// [`SET_TIME_DEFER_NS`] past.
    pub(crate) fn take_due(&mut self) -> Vec<E> {
        let mut due = std::mem::take(&mut self.overflow);
        while self.pending.front().is_some_and(|front| {
            front.timestamp_ns().saturating_add(SET_TIME_DEFER_NS) <= self.clock_ns
        }) {
            due.extend(self.pending.pop_front());
        }
        due
    }
}
