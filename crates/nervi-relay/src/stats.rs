//! What the relay measures about itself, for the site's Relay performance page (`GET /relay/metrics`, with the secret).
//!
//!  * **Round trip** to each peer: the relay pings every few seconds and times the pong (the learner's browser, and the lab computer's link).
//!  * **Jitter**: how much that round trip moves from one sample to the next, the way RFC 3550 smooths it: `j += (|rtt - last_rtt| - j) / 16`.
//!  * **Lag**: how long a frame waited inside the relay, from the moment it arrived to the moment it was written to the other side (a slow
//!    reader makes this grow before the relay lets it go).
//!  * **Active consoles and links**, bytes each way, and totals of what was refused or let go.
//!
//! Nothing here is stored: the site asks every minute and keeps the history.

use serde_json::{json, Value};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// How long the overall figures look back.
pub const WINDOW: Duration = Duration::from_secs(300);
/// The most samples kept in that window (a busy relay with many consoles would otherwise grow it without end).
const WINDOW_CAP: usize = 50_000;

fn ms(us: f64) -> f64 {
    (us / 10.0).round() / 100.0
}

#[derive(Default)]
struct MeterState {
    rtt_us: Option<u64>,
    last_rtt_us: Option<u64>,
    jitter_us: f64,
    pings: u64,
    lag_ewma_us: f64,
    lag_max_us: u64,
    lag_samples: u64,
}

/// Round trip, jitter and lag of one peer.
#[derive(Default)]
pub struct Meter(Mutex<MeterState>);

/// A moment in a meter's life, in milliseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Reading {
    pub rtt_ms: Option<f64>,
    pub jitter_ms: f64,
    pub lag_ms: f64,
    pub lag_max_ms: f64,
}

impl Meter {
    /// A pong came back after `rtt`.
    pub fn rtt_sample(&self, rtt: Duration) {
        let mut s = self.0.lock().unwrap();
        let now = rtt.as_micros() as u64;
        if let Some(last) = s.last_rtt_us {
            let d = now.abs_diff(last) as f64;
            s.jitter_us += (d - s.jitter_us) / 16.0;
        }
        s.last_rtt_us = Some(now);
        s.rtt_us = Some(now);
        s.pings += 1;
    }

    /// A frame waited `lag` inside the relay.
    pub fn lag_sample(&self, lag: Duration) {
        let mut s = self.0.lock().unwrap();
        let us = lag.as_micros() as u64;
        s.lag_ewma_us = if s.lag_samples == 0 {
            us as f64
        } else {
            s.lag_ewma_us + (us as f64 - s.lag_ewma_us) / 8.0
        };
        s.lag_max_us = s.lag_max_us.max(us);
        s.lag_samples += 1;
    }

    pub fn reading(&self) -> Reading {
        let s = self.0.lock().unwrap();
        Reading {
            rtt_ms: s.rtt_us.map(|u| ms(u as f64)),
            jitter_ms: ms(s.jitter_us),
            lag_ms: ms(s.lag_ewma_us),
            lag_max_ms: ms(s.lag_max_us as f64),
        }
    }

    /// The worst lag since the last call (for the window: each ping tick takes it and starts again).
    pub fn take_lag_max_us(&self) -> u64 {
        std::mem::take(&mut self.0.lock().unwrap().lag_max_us)
    }

    pub fn pings(&self) -> u64 {
        self.0.lock().unwrap().pings
    }
}

/// One reading of one console, kept in the overall window.
#[derive(Clone, Copy, Debug)]
struct Sample {
    at: Instant,
    rtt_us: u64,
    jitter_us: f64,
    lag_max_us: u64,
}

/// Counts of what happened, since the relay started.
#[derive(Default)]
pub struct Totals {
    pub consoles_opened: AtomicU64,
    pub refused_ticket: AtomicU64,
    pub refused_not_linked: AtomicU64,
    pub refused_full: AtomicU64,
    pub dropped_slow: AtomicU64,
    pub agent_links: AtomicU64,
    pub bytes_to_browsers: AtomicU64,
    pub bytes_to_computers: AtomicU64,
}

pub struct Stats {
    pub started: Instant,
    pub totals: Totals,
    window: Mutex<VecDeque<Sample>>,
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            totals: Totals::default(),
            window: Mutex::new(VecDeque::new()),
        }
    }
}

impl Stats {
    pub fn add(counter: &AtomicU64, n: u64) {
        counter.fetch_add(n, Ordering::Relaxed);
    }

    /// A console's round trip, jitter and its worst lag since the last sample, into the overall window.
    pub fn record(&self, rtt: Duration, jitter_us: f64, lag_max_us: u64) {
        let mut w = self.window.lock().unwrap();
        let at = Instant::now();
        while w.front().is_some_and(|s| at.duration_since(s.at) > WINDOW) || w.len() >= WINDOW_CAP {
            w.pop_front();
        }
        w.push_back(Sample {
            at,
            rtt_us: rtt.as_micros() as u64,
            jitter_us,
            lag_max_us,
        });
    }

    /// The overall figures for the last five minutes.
    pub fn window_json(&self) -> Value {
        let at = Instant::now();
        let w = self.window.lock().unwrap();
        let live: Vec<&Sample> = w
            .iter()
            .filter(|s| at.duration_since(s.at) <= WINDOW)
            .collect();
        if live.is_empty() {
            return json!({ "seconds": WINDOW.as_secs(), "samples": 0 });
        }
        let mut rtts: Vec<u64> = live.iter().map(|s| s.rtt_us).collect();
        let mut lags: Vec<u64> = live.iter().map(|s| s.lag_max_us).collect();
        rtts.sort_unstable();
        lags.sort_unstable();
        let jitter = live.iter().map(|s| s.jitter_us).sum::<f64>() / live.len() as f64;
        json!({
            "seconds": WINDOW.as_secs(),
            "samples": live.len(),
            "rtt_p50_ms": ms(percentile(&rtts, 50) as f64),
            "rtt_p95_ms": ms(percentile(&rtts, 95) as f64),
            "rtt_max_ms": ms(*rtts.last().unwrap() as f64),
            "jitter_avg_ms": ms(jitter),
            "lag_p50_ms": ms(percentile(&lags, 50) as f64),
            "lag_p95_ms": ms(percentile(&lags, 95) as f64),
            "lag_max_ms": ms(*lags.last().unwrap() as f64),
        })
    }

    pub fn totals_json(&self) -> Value {
        let t = &self.totals;
        let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
        json!({
            "consoles_opened": get(&t.consoles_opened),
            "refused_ticket": get(&t.refused_ticket),
            "refused_not_linked": get(&t.refused_not_linked),
            "refused_full": get(&t.refused_full),
            "dropped_slow": get(&t.dropped_slow),
            "agent_links": get(&t.agent_links),
            "bytes_to_browsers": get(&t.bytes_to_browsers),
            "bytes_to_computers": get(&t.bytes_to_computers),
        })
    }
}

/// Nearest-rank percentile of an ascending list.
pub fn percentile(sorted: &[u64], p: u32) -> u64 {
    if sorted.is_empty() {
        return 0;
    }
    let rank = ((p as f64 / 100.0) * sorted.len() as f64).ceil() as usize;
    sorted[rank.clamp(1, sorted.len()) - 1]
}

/// The bytes a ping carries: its number, so a pong can be matched to it.
pub fn ping_payload(seq: u64) -> Vec<u8> {
    seq.to_be_bytes().to_vec()
}

pub fn pong_seq(payload: &[u8]) -> Option<u64> {
    <[u8; 8]>::try_from(payload).ok().map(u64::from_be_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_steady_round_trip_has_no_jitter_and_a_moving_one_has_some() {
        let steady = Meter::default();
        for _ in 0..10 {
            steady.rtt_sample(Duration::from_millis(40));
        }
        assert_eq!(steady.reading().rtt_ms, Some(40.0));
        assert_eq!(steady.reading().jitter_ms, 0.0);

        let moving = Meter::default();
        for rtt in [40, 80, 40, 80, 40, 80, 40, 80] {
            moving.rtt_sample(Duration::from_millis(rtt));
        }
        let j = moving.reading().jitter_ms;
        // each step is 40 ms; the smoothing (1/16) climbs towards it: after 7 steps 40 * (1 - (15/16)^7) = 14.8
        assert!((14.0..15.6).contains(&j), "{j}");
        assert_eq!(moving.pings(), 8);
    }

    #[test]
    fn jitter_follows_rfc_3550_one_step_at_a_time() {
        let m = Meter::default();
        m.rtt_sample(Duration::from_millis(100));
        m.rtt_sample(Duration::from_millis(116)); // |d| = 16 ms: j = 0 + (16 - 0) / 16 = 1 ms
        assert_eq!(m.reading().jitter_ms, 1.0);
        m.rtt_sample(Duration::from_millis(100)); // |d| = 16 ms: j = 1 + (16 - 1) / 16 = 1.9375 ms
        assert_eq!(m.reading().jitter_ms, 1.94);
    }

    #[test]
    fn lag_is_smoothed_and_its_worst_is_taken_once() {
        let m = Meter::default();
        m.lag_sample(Duration::from_millis(8));
        assert_eq!(m.reading().lag_ms, 8.0);
        m.lag_sample(Duration::from_millis(16)); // 8 + (16 - 8) / 8 = 9
        assert_eq!(m.reading().lag_ms, 9.0);
        m.lag_sample(Duration::from_millis(2));
        assert_eq!(m.reading().lag_max_ms, 16.0);
        assert_eq!(m.take_lag_max_us(), 16_000);
        assert_eq!(
            m.take_lag_max_us(),
            0,
            "taken, so the next window starts again"
        );
    }

    #[test]
    fn percentiles_are_nearest_rank() {
        let v: Vec<u64> = (1..=100).collect();
        assert_eq!(
            (percentile(&v, 50), percentile(&v, 95), percentile(&v, 100)),
            (50, 95, 100)
        );
        assert_eq!(percentile(&[7], 95), 7);
        assert_eq!(percentile(&[], 50), 0);
    }

    #[test]
    fn the_window_gives_overall_figures_and_nothing_when_empty() {
        let stats = Stats::default();
        assert_eq!(stats.window_json()["samples"], 0);
        for rtt in [10u64, 20, 30, 40, 100] {
            stats.record(Duration::from_millis(rtt), 2_000.0, rtt * 100);
        }
        let w = stats.window_json();
        assert_eq!(w["samples"], 5);
        assert_eq!(w["rtt_p50_ms"], 30.0);
        assert_eq!(w["rtt_p95_ms"], 100.0);
        assert_eq!(w["jitter_avg_ms"], 2.0);
        assert_eq!(w["lag_max_ms"], 10.0);
    }

    #[test]
    fn a_ping_is_matched_to_its_pong_by_its_number() {
        assert_eq!(
            pong_seq(&ping_payload(0x0102_0304_0506_0708)),
            Some(0x0102_0304_0506_0708)
        );
        assert_eq!(pong_seq(b"short"), None);
        assert_eq!(pong_seq(&[]), None);
    }

    #[test]
    fn totals_count_what_is_added() {
        let stats = Stats::default();
        Stats::add(&stats.totals.dropped_slow, 2);
        Stats::add(&stats.totals.bytes_to_browsers, 1000);
        let t = stats.totals_json();
        assert_eq!(
            (
                t["dropped_slow"].as_u64(),
                t["bytes_to_browsers"].as_u64(),
                t["refused_full"].as_u64()
            ),
            (Some(2), Some(1000), Some(0))
        );
    }

    #[test]
    fn the_tunnel_connector_is_found_by_the_name_of_a_process() {
        let dir = std::env::temp_dir().join(format!("nervi-proc-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let proc = |pid: &str, name: &str| {
            std::fs::create_dir_all(dir.join(pid)).unwrap();
            std::fs::write(dir.join(pid).join("comm"), format!("{name}\n")).unwrap();
        };
        assert!(
            !crate::tunnel_connector_running(&dir),
            "no process table at all"
        );
        proc("101", "nginx");
        proc("102", "nervi-relay");
        proc("self", "cloudflared"); // not a process number
        assert!(!crate::tunnel_connector_running(&dir));
        proc("4242", "cloudflared");
        assert!(crate::tunnel_connector_running(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
