//! The wall clock, read the one way the pipeline needs it.

/// Seconds since the Unix epoch now; 0 if the clock is set before it, which every comparison
/// against a snapshot's build time then treats as "not expired yet".
pub(crate) fn unix_now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}
