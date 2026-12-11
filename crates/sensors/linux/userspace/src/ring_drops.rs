//! Events the probes lost to a full ring buffer (#304), read from the eBPF map `RING_DROPS` and
//! reported as one log line per ring that lost events since the last report, instead of the
//! aya-log line per lost event the probes used to emit. The same report reads the two counters
//! of the syscalls whose event is built at their exit (#89): an exit that found no pending entry
//! to pair with, because the entry could not be stored or did not match, emits nothing.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use aya::maps::{MapData, PerCpuArray};
use schema::sensor::SensorError;
use sensor_linux_wire::ring;

use crate::ebpf::err;

/// The per-CPU counters of the exit-built syscalls (accept, accept4, `memfd_create`, recvfrom,
/// socket) whose event was dropped, and the cause each one names in the log.
const PENDING_EXIT_COUNTERS: [(&str, &str); 2] = [
    // The entry could not be stored in `PENDING_SYSCALL_EXIT`, even after the LRU's eviction.
    ("PENDING_SYSCALL_EXIT_DROPPED", "pending_map_full"),
    // The exit's syscall number could not be read or was not the one stored at entry.
    ("PENDING_EXIT_MISMATCH_DROPPED", "syscall_mismatch"),
];

/// The running drop totals the agent reports in its health beacon (#335), refreshed at each
/// report. Cumulative since the sensor started, like the counters in the map.
#[derive(Debug, Default)]
pub struct RingDropTotals {
    all: AtomicU64,
    exec: AtomicU64,
    syscall_exit: AtomicU64,
}

impl RingDropTotals {
    /// Both totals as one consistent pair, `(all, exec)`: the events lost to a full ring summed
    /// over every ring, and those lost from the exec ring alone, with `exec <= all`.
    ///
    /// Both only grow. `publish` stores `all` before `exec` (`Release`), and this loads `exec`
    /// first (`Acquire`), so the `all` it then reads is from the same report or a later one,
    /// never an older one: a beacon read across a report cannot show more exec losses than losses.
    #[must_use]
    pub fn snapshot(&self) -> (u64, u64) {
        let exec = self.exec.load(Ordering::Acquire);
        let all = self.all.load(Ordering::Relaxed);
        (all, exec)
    }

    /// The events of exit-built syscalls dropped because their exit could not be paired with the
    /// entry (#89), both causes summed. Not part of [`Self::snapshot`]: no ring is involved.
    #[must_use]
    pub fn syscall_exit_dropped(&self) -> u64 {
        self.syscall_exit.load(Ordering::Relaxed)
    }

    fn publish(&self, totals: &[u64; ring::COUNT as usize]) {
        let all = totals.iter().fold(0u64, |sum, n| sum.saturating_add(*n));
        self.all.store(all, Ordering::Relaxed);
        self.exec
            .store(totals[ring::EXEC as usize], Ordering::Release);
    }

    fn publish_syscall_exit(&self, totals: &[u64]) {
        let sum = totals.iter().fold(0u64, |sum, n| sum.saturating_add(*n));
        self.syscall_exit.store(sum, Ordering::Relaxed);
    }
}

/// The per-ring drop counters, the exit-built syscalls' drop counters, and the totals already
/// reported.
pub(crate) struct RingDrops {
    map: PerCpuArray<MapData, u64>,
    seen: [u64; ring::COUNT as usize],
    pending: [PerCpuArray<MapData, u64>; PENDING_EXIT_COUNTERS.len()],
    pending_seen: [u64; PENDING_EXIT_COUNTERS.len()],
    published: Arc<RingDropTotals>,
}

/// Takes the per-CPU `u64` array `name` out of the loaded object.
fn take_counter(
    ebpf: &mut aya::Ebpf,
    name: &str,
) -> Result<PerCpuArray<MapData, u64>, SensorError> {
    let map = ebpf
        .take_map(name)
        .ok_or_else(|| err(format!("map {name} not found in eBPF object")))?;
    PerCpuArray::try_from(map).map_err(|e| err(format!("{name} is not a per-CPU u64 array: {e}")))
}

/// The CPUs of `slot` summed, or `last` when the slot cannot be read: a slot that cannot be read
/// keeps its last total, so it reports nothing this time.
fn slot_total(map: &PerCpuArray<MapData, u64>, slot: u32, last: u64) -> u64 {
    map.get(&slot, 0).map_or(last, |per_cpu| {
        per_cpu.iter().fold(0u64, |sum, n| sum.saturating_add(*n))
    })
}

impl RingDrops {
    /// Takes `RING_DROPS` and the two exit-pairing counters out of the loaded object.
    ///
    /// # Errors
    ///
    /// Returns [`SensorError`] when a map is missing or is not a per-CPU array of `u64`.
    pub(crate) fn take(
        ebpf: &mut aya::Ebpf,
        published: Arc<RingDropTotals>,
    ) -> Result<Self, SensorError> {
        let map = take_counter(ebpf, "RING_DROPS")?;
        let pending = [
            take_counter(ebpf, PENDING_EXIT_COUNTERS[0].0)?,
            take_counter(ebpf, PENDING_EXIT_COUNTERS[1].0)?,
        ];
        Ok(Self {
            map,
            seen: [0; ring::COUNT as usize],
            pending,
            pending_seen: [0; PENDING_EXIT_COUNTERS.len()],
            published,
        })
    }

    /// Logs one warning per ring whose drop count grew since the last call, and one per cause of
    /// dropped syscall exits that grew, and publishes the totals for the health beacon.
    pub(crate) fn report(&mut self) {
        let mut totals = [0u64; ring::COUNT as usize];
        for (slot, total) in (0..ring::COUNT).zip(totals.iter_mut()) {
            *total = slot_total(&self.map, slot, self.seen[slot as usize]);
        }
        self.published.publish(&totals);
        for (slot, dropped, total) in ring::grown(&mut self.seen, &totals) {
            tracing::warn!(
                ring = ring::NAMES[slot],
                dropped,
                total,
                "sensor-linux: ring buffer full, events dropped"
            );
        }

        let mut pending_totals = [0u64; PENDING_EXIT_COUNTERS.len()];
        for ((map, last), total) in self
            .pending
            .iter()
            .zip(self.pending_seen)
            .zip(pending_totals.iter_mut())
        {
            *total = slot_total(map, 0, last);
        }
        self.published.publish_syscall_exit(&pending_totals);
        for (index, dropped, total) in ring::grown(&mut self.pending_seen, &pending_totals) {
            tracing::warn!(
                cause = PENDING_EXIT_COUNTERS[index].1,
                dropped,
                total,
                "sensor-linux: syscall exits not paired with their entry, events dropped"
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_published_totals_are_the_sum_of_every_ring_and_the_exec_ring_alone() {
        let totals = RingDropTotals::default();
        let mut slots = [0u64; ring::COUNT as usize];
        slots[ring::EXEC as usize] = 4;
        slots[ring::FILE_OPEN as usize] = 1_000;
        slots[ring::NAMESPACE as usize] = u64::MAX;
        totals.publish(&slots);
        assert_eq!(totals.snapshot(), (u64::MAX, 4));
        slots[ring::NAMESPACE as usize] = 0;
        totals.publish(&slots);
        assert_eq!(totals.snapshot(), (1_004, 4));
    }

    #[test]
    fn the_dropped_syscall_exits_are_both_causes_summed_apart_from_the_rings() {
        let totals = RingDropTotals::default();
        totals.publish_syscall_exit(&[3, 9]);
        assert_eq!(totals.syscall_exit_dropped(), 12);
        assert_eq!(totals.snapshot(), (0, 0), "no ring lost anything");
        totals.publish_syscall_exit(&[u64::MAX, 1]);
        assert_eq!(totals.syscall_exit_dropped(), u64::MAX);
    }

    #[test]
    fn each_exit_counter_is_a_map_of_the_probes() {
        let symbols = include_str!("../../ebpf/symbols.txt");
        for (map, _) in PENDING_EXIT_COUNTERS {
            assert!(
                symbols
                    .lines()
                    .any(|line| line == format!("map maps {map}")),
                "{map} is not in the eBPF object's symbols"
            );
        }
    }
}
