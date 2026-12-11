//! Events the uprobes lost to a full ring buffer (#89). This sensor loads its own instance of the
//! eBPF object, so the `RING_DROPS` its probes count is not the one the primary sensor reads:
//! without this reader the `dns_query`, `tls_capture` and `readline` rings lost events silently.
//! Read on a timer like the primary sensor's, one log line per ring that lost events, and the
//! running total is added to the beacon's `ring_dropped` by the agent.

use std::sync::{
    Arc,
    atomic::{AtomicU64, Ordering},
};

use aya::maps::{MapData, PerCpuArray};
use schema::sensor::SensorError;
use sensor_linux_wire::ring;
use tracing::warn;

/// The per-ring drop counters of this sensor's object, and the total already published.
pub(crate) struct RingDrops {
    map: PerCpuArray<MapData, u64>,
    seen: [u64; ring::COUNT as usize],
    published: Arc<AtomicU64>,
}

impl RingDrops {
    /// Takes `RING_DROPS` out of the loaded object.
    ///
    /// # Errors
    ///
    /// Returns [`SensorError`] when the map is missing or is not a per-CPU array of `u64`.
    pub(crate) fn take(
        ebpf: &mut aya::Ebpf,
        published: Arc<AtomicU64>,
    ) -> Result<Self, SensorError> {
        let map = ebpf.take_map("RING_DROPS").ok_or_else(|| {
            SensorError::from("map RING_DROPS not found in eBPF object".to_string())
        })?;
        let map = PerCpuArray::try_from(map).map_err(|e| {
            SensorError::from(format!("RING_DROPS is not a per-CPU u64 array: {e}"))
        })?;
        Ok(Self {
            map,
            seen: [0; ring::COUNT as usize],
            published,
        })
    }

    /// Logs one warning per ring whose drop count grew since the last call, and publishes the
    /// total over every ring of this object.
    pub(crate) fn report(&mut self) {
        let mut totals = [0u64; ring::COUNT as usize];
        for (slot, total) in (0..ring::COUNT).zip(totals.iter_mut()) {
            // A slot that cannot be read keeps its last total, so it reports nothing this time.
            *total = self
                .map
                .get(&slot, 0)
                .map_or(self.seen[slot as usize], |per_cpu| {
                    per_cpu.iter().fold(0u64, |sum, n| sum.saturating_add(*n))
                });
        }
        self.published.store(sum(&totals), Ordering::Relaxed);
        for (slot, dropped, total) in ring::grown(&mut self.seen, &totals) {
            warn!(
                ring = ring::NAMES[slot],
                dropped, total, "sensor-linux-uprobes: ring buffer full, events dropped"
            );
        }
    }
}

/// Every slot summed, saturating.
fn sum(totals: &[u64]) -> u64 {
    totals.iter().fold(0u64, |sum, n| sum.saturating_add(*n))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_published_total_is_every_slot_summed_without_overflow() {
        assert_eq!(sum(&[0, 3, 4]), 7);
        assert_eq!(sum(&[u64::MAX, 1]), u64::MAX);
    }
}
