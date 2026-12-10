//! Suspend/wake detection without a platform-specific dependency.
//!
//! The guard's state machine has a `Sleeping`/`Holding` phase, but a phase nobody ever enters is
//! just a comment. This module supplies the event that drives it.
//!
//! Two clocks disagree exactly when the machine slept: the monotonic clock (`Instant`) stops while
//! the system is suspended on Linux, macOS and Windows, whereas the wall clock (`SystemTime`) keeps
//! advancing. If a tick sees the wall clock move much further than the monotonic clock, the machine
//! was suspended in between, and the difference is (approximately) how long for.
//!
//! This is deliberately not logind/IOKit/`WM_POWERBROADCAST`: those need a bus connection, a
//! platform binding or a window handle, and all three fail in the places a client actually runs
//! (containers, SSH sessions, headless machines). The clock comparison works everywhere, needs no
//! privileges, and is testable as a pure function. The manual `/link/sleep` and `/link/wake` hooks
//! remain available for a desktop shell that does have real power events.

use std::time::{Duration, Instant, SystemTime};

/// Default slack when comparing the two clocks.
///
/// A normal tick moves both clocks by the same amount, so the difference is noise (a few
/// milliseconds, more on a loaded machine or after an NTP step). Anything larger than this is a
/// suspend. Kept generous on purpose: a false positive only re-engages the guard briefly, whereas a
/// false negative is a leak window.
pub const DEFAULT_SLACK: Duration = Duration::from_secs(15);

/// The pure decision: given how far each clock moved during one tick, was there a suspend?
///
/// Returns the approximate suspended duration when the wall clock advanced at least `slack` more
/// than the monotonic clock.
pub fn suspend_gap_with_slack(
    monotonic: Duration,
    wall: Duration,
    slack: Duration,
) -> Option<Duration> {
    let diff = wall.checked_sub(monotonic)?;
    if diff > slack {
        Some(diff)
    } else {
        None
    }
}

/// [`suspend_gap_with_slack`] using the configured slack (`TETHER_SUSPEND_SLACK_SECS`).
pub fn suspend_gap(monotonic: Duration, wall: Duration) -> Option<Duration> {
    suspend_gap_with_slack(monotonic, wall, configured_slack())
}

fn configured_slack() -> Duration {
    std::env::var("TETHER_SUSPEND_SLACK_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(Duration::from_secs)
        .unwrap_or(DEFAULT_SLACK)
}

/// A pair of clocks sampled at the last tick.
#[derive(Debug, Clone)]
pub struct Clock {
    monotonic: Instant,
    wall: SystemTime,
}

impl Clock {
    pub fn new() -> Self {
        Self {
            monotonic: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// Compare both clocks against the previous tick and re-sample.
    ///
    /// Call this once per monitor iteration, *before* probing, so a wake is handled before the
    /// probe decides the line is healthy.
    pub fn tick(&mut self) -> Option<Duration> {
        let monotonic_now = Instant::now();
        let wall_now = SystemTime::now();
        let monotonic = monotonic_now.duration_since(self.monotonic);
        let wall = wall_now.duration_since(self.wall).unwrap_or_default();
        self.monotonic = monotonic_now;
        self.wall = wall_now;
        suspend_gap(monotonic, wall)
    }
}

impl Default for Clock {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_normal_tick_is_not_a_suspend() {
        assert_eq!(
            suspend_gap_with_slack(
                Duration::from_secs(30),
                Duration::from_secs(30),
                DEFAULT_SLACK
            ),
            None
        );
    }

    #[test]
    fn small_clock_drift_is_tolerated() {
        // An NTP step or scheduler jitter must not be mistaken for a suspend.
        assert_eq!(
            suspend_gap_with_slack(
                Duration::from_secs(30),
                Duration::from_secs(33),
                DEFAULT_SLACK
            ),
            None
        );
    }

    #[test]
    fn a_long_suspend_is_detected_with_its_length() {
        let gap = suspend_gap_with_slack(
            Duration::from_secs(30),
            Duration::from_secs(3630),
            DEFAULT_SLACK,
        );
        assert_eq!(gap, Some(Duration::from_secs(3600)));
    }

    #[test]
    fn a_wall_clock_that_went_backwards_is_not_a_suspend() {
        // checked_sub returns None, and an NTP correction must not engage the guard.
        assert_eq!(
            suspend_gap_with_slack(
                Duration::from_secs(30),
                Duration::from_secs(10),
                DEFAULT_SLACK
            ),
            None
        );
    }

    #[test]
    fn a_fresh_clock_tick_is_quiet() {
        let mut clock = Clock::new();
        // No sleep between construction and the first tick.
        assert_eq!(clock.tick(), None);
    }
}
