//! How often the ML correlation scorer runs for one process (issue #465 follow-up).
//!
//! `DetectionSink::correlate` used to run the model once per event, on the capture thread and
//! under the correlator lock. The shipped model is an ONNX graph of about 2,700 nodes, so each
//! run costs 0.5 to 0.9 ms (lab, 2026-12-10): a burst of a few thousand events from one process
//! delayed every rule alert behind it by about five seconds (`persistence-paths` on Rocky 9).
//!
//! The throttle lets a process be scored again only once [`ML_SCORE_INTERVAL_NS`] of *event* time
//! has passed since its last score. Event time, not the wall clock, so a replay of a recorded
//! `events.jsonl` makes the same decisions as the run that recorded it.
//!
//! What this cannot do, by construction:
//! - It cannot raise or hide a rule alert: the rules never read the ML term.
//! - It cannot exonerate. The belief keeps the strongest ML evidence seen
//!   (`correlator::bayes::apply_ml_llr`) and a skipped score adds nothing, so scoring less often
//!   can only miss a peak, never undo one.
//!
//! What it must not do, and why each rule below exists:
//! - A key is `(pid, generation)`, never the pid alone: a process that reuses a pid must not
//!   inherit the previous one's slot.
//! - An exec, a connect or a network flow always scores: they change the counters the model
//!   reads that matter most (`spawn_count`, `connect_count`, `has_full_chain`), and they are
//!   rare next to opens.
//! - The first events of a key always score, so the first score the model can give is not
//!   delayed by a slot spent on an event below the model's event minimum.
//! - An event stamped earlier than the slot (out-of-order delivery, a clock step) scores: the
//!   slot never suppresses on a timestamp it cannot trust.
//! - The table is bounded. When it evicts a key the process is scored again at once: the
//!   bound costs inference time, never coverage.

use schema::Event;
use store::BoundedMap;

/// Event time that must pass before a process is scored again.
pub(super) const ML_SCORE_INTERVAL_NS: u64 = 250_000_000;

/// Events of a key that are scored whatever the interval says.
const ALWAYS_SCORE_FIRST: u32 = 8;

/// Most processes whose slot is remembered.
const MAX_SLOTS: usize = 4096;

/// What the throttle remembers about one process incarnation.
struct Slot {
    last_scored_ns: u64,
    seen: u32,
}

/// Per-process limiter on how often the ML scorer runs.
pub(super) struct MlThrottle {
    slots: BoundedMap<(u32, Option<u64>), Slot>,
}

/// Whether `event` changes a counter the model weighs most, so it is scored at once.
fn is_strong(event: &Event) -> bool {
    matches!(
        event,
        Event::Exec(_) | Event::Connect(_) | Event::NetworkFlow(_)
    )
}

impl MlThrottle {
    pub(super) fn new() -> Self {
        Self::with_capacity(MAX_SLOTS)
    }

    fn with_capacity(cap: usize) -> Self {
        Self {
            slots: BoundedMap::new(cap),
        }
    }

    /// Whether the scorer should run for `event`, and records it when it does.
    pub(super) fn should_score(&mut self, event: &Event) -> bool {
        let meta = event.meta();
        self.decide(
            (meta.pid, meta.process_generation),
            meta.timestamp_ns,
            is_strong(event),
        )
    }

    fn decide(&mut self, key: (u32, Option<u64>), ts_ns: u64, strong: bool) -> bool {
        let Some(slot) = self.slots.get_mut(&key) else {
            self.slots.insert(
                key,
                Slot {
                    last_scored_ns: ts_ns,
                    seen: 1,
                },
            );
            return true;
        };
        slot.seen = slot.seen.saturating_add(1);
        let due = ts_ns < slot.last_scored_ns
            || ts_ns - slot.last_scored_ns >= ML_SCORE_INTERVAL_NS
            || slot.seen <= ALWAYS_SCORE_FIRST
            || strong;
        if due {
            slot.last_scored_ns = ts_ns;
        }
        due
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const KEY: (u32, Option<u64>) = (100, Some(7));
    const MS: u64 = 1_000_000;

    /// A throttle whose key already used up its always-scored first events.
    fn warmed() -> MlThrottle {
        let mut t = MlThrottle::new();
        for i in 0..u64::from(ALWAYS_SCORE_FIRST) {
            assert!(t.decide(KEY, i, false), "event {i} is among the first");
        }
        t
    }

    #[test]
    fn the_first_events_of_a_key_are_always_scored() {
        let mut t = MlThrottle::new();
        for i in 0..u64::from(ALWAYS_SCORE_FIRST) {
            assert!(t.decide(KEY, i, false));
        }
    }

    #[test]
    fn a_weak_event_inside_the_interval_is_skipped() {
        let mut t = warmed();
        let base = 10_000 * MS;
        assert!(
            t.decide(KEY, base, false),
            "past the interval since the slot"
        );
        assert!(!t.decide(KEY, base + 1, false));
        assert!(!t.decide(KEY, base + ML_SCORE_INTERVAL_NS - 1, false));
    }

    #[test]
    fn a_weak_event_after_the_interval_is_scored_and_moves_the_slot() {
        let mut t = warmed();
        let base = 10_000 * MS;
        assert!(t.decide(KEY, base, false));
        assert!(t.decide(KEY, base + ML_SCORE_INTERVAL_NS, false));
        assert!(!t.decide(KEY, base + ML_SCORE_INTERVAL_NS + 1, false));
    }

    #[test]
    fn a_strong_event_is_scored_inside_the_interval() {
        let mut t = warmed();
        let base = 10_000 * MS;
        assert!(t.decide(KEY, base, false));
        assert!(t.decide(KEY, base + 1, true));
        assert!(
            !t.decide(KEY, base + 2, false),
            "the strong event moved the slot"
        );
    }

    #[test]
    fn an_event_stamped_before_the_slot_is_scored() {
        let mut t = warmed();
        let base = 10_000 * MS;
        assert!(t.decide(KEY, base, false));
        assert!(t.decide(KEY, base - 5 * MS, false));
    }

    #[test]
    fn another_generation_of_the_same_pid_has_its_own_slot() {
        let mut t = warmed();
        let base = 10_000 * MS;
        assert!(t.decide(KEY, base, false));
        assert!(!t.decide(KEY, base + 1, false));
        let reused = (KEY.0, Some(8));
        assert!(
            t.decide(reused, base + 2, false),
            "a new incarnation starts fresh"
        );
        assert!(
            t.decide((KEY.0, None), base + 3, false),
            "so does an unstamped one"
        );
    }

    #[test]
    fn an_evicted_process_is_scored_again_at_once() {
        let mut t = MlThrottle::with_capacity(2);
        let base = 10_000 * MS;
        for pid in 0..64u32 {
            assert!(t.decide((pid, None), base, false), "pid {pid}: first sight");
        }
        // Far more keys than the cap went through: whichever were evicted score again, none is
        // ever suppressed because of a slot it no longer holds.
        let mut scored_again = 0;
        for pid in 0..64u32 {
            if t.decide((pid, None), base + 1, false) {
                scored_again += 1;
            }
        }
        assert!(scored_again >= 60, "only {scored_again} of 64 rescored");
    }

    #[test]
    fn a_burst_from_one_process_costs_a_handful_of_scores() {
        let mut t = MlThrottle::new();
        let mut scored = 0;
        // 3,000 weak events in 2 s of event time, as the persistence-paths burst.
        for i in 0..3_000u64 {
            if t.decide(KEY, 1_000 * MS + i * 2 * MS / 3, false) {
                scored += 1;
            }
        }
        assert!(scored < 20, "{scored} scores for 3,000 events");
    }
}
