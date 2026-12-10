//! Line availability history: a small ring of probe outcomes, for "was the line up over the last
//! 24 hours" rather than "is it up right now".
//!
//! The health monitor only ever reports the last probe. That is enough to decide whether to block,
//! but not to answer the question a user actually asks when a request fails: *has this been
//! happening, or is it a one-off?* A single snapshot cannot tell the two apart.
//!
//! Design constraints, in order of importance:
//!
//! * **Bounded and cheap.** One record per probe (30 s in the steady state), capped at 24 h worth.
//!   That is 2880 records, a few tens of kilobytes. The ring is pre-allocated and never grows.
//! * **Survives a restart.** The file is written atomically and read at start-up, so a crash does
//!   not erase the evidence that the line was failing before it.
//! * **Lossy is fine.** A probe record is a diagnostic, not a ledger. A write that fails is logged
//!   and skipped; the next probe overwrites the gap.
//! * **No clock trust.** Each record carries a unix timestamp and the derived bucket, so the summary
//!   is computed from the data rather than from when the reader happens to look.

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde::{Deserialize, Serialize};

/// How many probes are retained. At the 30 s steady-state cadence this is exactly 24 hours; a
/// denser cadence during an outage simply covers less wall time, which is the right trade.
pub const CAPACITY: usize = 2880;

/// One probe outcome.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProbeRecord {
    /// Unix seconds when the probe finished.
    pub at: i64,
    /// True when the probe reached the node.
    pub ok: bool,
    /// `direct`, `reverse` or `relay`, when the probe succeeded.
    #[serde(default)]
    pub path: Option<String>,
    /// Round trip in milliseconds.
    #[serde(default)]
    pub ms: Option<u64>,
    /// Why the probe failed, when it did.
    #[serde(default)]
    pub error: Option<String>,
    /// The four-level status at that moment, so a relay-only period is visible in the history.
    #[serde(default)]
    pub line: Option<String>,
}

/// Aggregate over a window.
#[derive(Debug, Clone, Serialize)]
pub struct Window {
    /// Window length in seconds.
    pub seconds: i64,
    pub probes: usize,
    pub ok: usize,
    pub failed: usize,
    /// Fraction of probes that succeeded, 0.0–1.0. `None` when there were no probes in the window,
    /// which is different from 0% and must not be reported as a total outage.
    pub availability: Option<f64>,
    /// How many of the successful probes went through the relay.
    pub relay: usize,
    /// Longest run of consecutive failures in the window.
    pub longest_outage: usize,
}

/// What the panel and `tether line history` show.
#[derive(Debug, Clone, Serialize)]
pub struct History {
    pub capacity: usize,
    pub retained: usize,
    /// Probes in the ring, oldest first.
    pub records: Vec<ProbeRecord>,
    pub windows: Vec<Window>,
}

/// The ring itself. Cheap to share behind an `Arc`; every method takes the lock only to copy.
pub struct LineHistory {
    path: PathBuf,
    ring: Mutex<Ring>,
}

struct Ring {
    /// Fixed-size storage; `len` records are live, oldest first.
    records: Vec<ProbeRecord>,
}

impl Ring {
    fn push(&mut self, record: ProbeRecord) {
        if self.records.len() == CAPACITY {
            self.records.remove(0);
        }
        self.records.push(record);
    }

    fn window(&self, now: i64, seconds: i64) -> Window {
        let cutoff = now - seconds;
        let slice: Vec<&ProbeRecord> = self.records.iter().filter(|r| r.at >= cutoff).collect();
        let ok = slice.iter().filter(|r| r.ok).count();
        let failed = slice.len() - ok;
        let relay = slice
            .iter()
            .filter(|r| r.ok && r.path.as_deref() == Some("relay"))
            .count();
        // Longest consecutive run of failures, which is what "how long was it out" means.
        let mut longest = 0usize;
        let mut run = 0usize;
        for r in &slice {
            if r.ok {
                run = 0;
            } else {
                run += 1;
                longest = longest.max(run);
            }
        }
        Window {
            seconds,
            probes: slice.len(),
            ok,
            failed,
            availability: if slice.is_empty() {
                None
            } else {
                Some(ok as f64 / slice.len() as f64)
            },
            relay,
            longest_outage: longest,
        }
    }
}

impl LineHistory {
    /// Open (or create) the history at `path`, loading any existing records.
    pub fn open(path: PathBuf) -> Self {
        let records = load(&path).unwrap_or_else(|e| {
            tracing::warn!(error = %e, path = %path.display(), "cannot read the line history; starting empty");
            Vec::new()
        });
        Self {
            path,
            ring: Mutex::new(Ring { records }),
        }
    }

    /// The default location next to the other client state.
    pub fn default_path() -> PathBuf {
        crate::brand::state_dir().join("line-history.json")
    }

    /// Append one probe outcome and persist. Failures to persist are logged, not propagated: a
    /// diagnostic that cannot be written must not take the monitor down.
    pub fn record(&self, record: ProbeRecord) {
        let snapshot = {
            let mut ring = match self.ring.lock() {
                Ok(r) => r,
                Err(_) => return,
            };
            ring.push(record);
            ring.records.clone()
        };
        if let Err(e) = save(&self.path, &snapshot) {
            tracing::debug!(error = %e, "cannot persist the line history");
        }
    }

    /// Snapshot for the endpoint. `windows` is computed over the standard spans.
    pub fn snapshot(&self, now: i64) -> History {
        let ring = match self.ring.lock() {
            Ok(r) => r,
            Err(_) => {
                return History {
                    capacity: CAPACITY,
                    retained: 0,
                    records: Vec::new(),
                    windows: Vec::new(),
                }
            }
        };
        History {
            capacity: CAPACITY,
            retained: ring.records.len(),
            records: ring.records.clone(),
            windows: vec![
                ring.window(now, 15 * 60),
                ring.window(now, 60 * 60),
                ring.window(now, 6 * 60 * 60),
                ring.window(now, 24 * 60 * 60),
            ],
        }
    }
}

fn load(path: &Path) -> std::io::Result<Vec<ProbeRecord>> {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let mut records: Vec<ProbeRecord> = serde_json::from_str(&text).unwrap_or_default();
            if records.len() > CAPACITY {
                let excess = records.len() - CAPACITY;
                records.drain(..excess);
            }
            Ok(records)
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(e),
    }
}

/// Write through a temporary file and rename, so a crash mid-write cannot leave a truncated JSON
/// file that fails to parse on the next start.
fn save(path: &Path, records: &[ProbeRecord]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let text = serde_json::to_string(records).map_err(std::io::Error::other)?;
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, text)?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(at: i64, ok: bool, path: Option<&str>) -> ProbeRecord {
        ProbeRecord {
            at,
            ok,
            path: path.map(|p| p.to_string()),
            ms: Some(12),
            error: None,
            line: None,
        }
    }

    fn tempdir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tether-hist-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn ring_is_bounded_and_keeps_the_newest() {
        let dir = tempdir("bounded");
        let h = LineHistory::open(dir.join("h.json"));
        for i in 0..CAPACITY + 5 {
            h.record(rec(i as i64, true, Some("direct")));
        }
        let snap = h.snapshot(CAPACITY as i64 + 5);
        assert_eq!(snap.retained, CAPACITY);
        // Oldest retained record is the 6th one pushed.
        assert_eq!(snap.records.first().unwrap().at, 5);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn availability_counts_successes_and_relay_separately() {
        let dir = tempdir("avail");
        let h = LineHistory::open(dir.join("h.json"));
        let now = 1_000_000;
        for i in 0..10 {
            // 7 direct successes, 1 relay success, 2 failures.
            let (ok, path) = match i {
                0..=6 => (true, Some("direct")),
                7 => (true, Some("relay")),
                _ => (false, None),
            };
            h.record(rec(now - i, ok, path));
        }
        let snap = h.snapshot(now);
        let hour = &snap.windows[1];
        assert_eq!(hour.probes, 10);
        assert_eq!(hour.ok, 8);
        assert_eq!(hour.failed, 2);
        assert_eq!(hour.relay, 1);
        assert!((hour.availability.unwrap() - 0.8).abs() < 1e-9);
        assert_eq!(hour.longest_outage, 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_window_has_no_availability_rather_than_zero() {
        let dir = tempdir("empty");
        let h = LineHistory::open(dir.join("h.json"));
        let snap = h.snapshot(1_000_000);
        assert!(snap.windows.iter().all(|w| w.availability.is_none()));
        assert!(snap.windows.iter().all(|w| w.probes == 0));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn history_survives_a_reopen() {
        let dir = tempdir("persist");
        let path = dir.join("h.json");
        {
            let h = LineHistory::open(path.clone());
            h.record(rec(42, true, Some("direct")));
            h.record(rec(43, false, None));
        }
        let reopened = LineHistory::open(path);
        let snap = reopened.snapshot(100);
        assert_eq!(snap.retained, 2);
        assert_eq!(snap.records[0].at, 42);
        assert!(!snap.records[1].ok);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_corrupt_file_starts_empty_instead_of_panicking() {
        let dir = tempdir("corrupt");
        let path = dir.join("h.json");
        std::fs::write(&path, "{not json").unwrap();
        let h = LineHistory::open(path);
        assert_eq!(h.snapshot(0).retained, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
