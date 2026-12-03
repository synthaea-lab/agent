//! The Linux T1070.006 requests waiting for their process's exec.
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

use std::collections::VecDeque;

use schema::FileSetTimeEvent;

/// How long past a request the stream clock must be before it is judged (5 s, as the identity
/// requests').
pub(crate) const SET_TIME_DEFER_NS: u64 = 5_000_000_000;

/// Requests waiting to be judged; past it, the oldest is judged at once.
pub(crate) const SET_TIME_PENDING_CAP: usize = 4096;

#[derive(Default)]
pub(crate) struct SetTimeQueue {
    pending: VecDeque<FileSetTimeEvent>,
    /// Requests pushed out of a full queue, judged on the next [`Self::take_due`].
    overflow: Vec<FileSetTimeEvent>,
    clock_ns: u64,
}

impl SetTimeQueue {
    /// Moves the stream clock.
    pub(crate) fn advance_clock(&mut self, timestamp_ns: u64) {
        self.clock_ns = self.clock_ns.max(timestamp_ns);
    }

    /// Queues `event` until its writer's exec has had time to arrive.
    pub(crate) fn push(&mut self, event: FileSetTimeEvent) {
        self.advance_clock(event.meta.timestamp_ns);
        if self.pending.len() >= SET_TIME_PENDING_CAP
            && let Some(oldest) = self.pending.pop_front()
        {
            self.overflow.push(oldest);
        }
        self.pending.push_back(event);
    }

    /// The requests to judge now: those pushed out of a full queue, then those the clock is
    /// [`SET_TIME_DEFER_NS`] past.
    pub(crate) fn take_due(&mut self) -> Vec<FileSetTimeEvent> {
        let mut due = std::mem::take(&mut self.overflow);
        while self.pending.front().is_some_and(|front| {
            front.meta.timestamp_ns.saturating_add(SET_TIME_DEFER_NS) <= self.clock_ns
        }) {
            due.extend(self.pending.pop_front());
        }
        due
    }
}
