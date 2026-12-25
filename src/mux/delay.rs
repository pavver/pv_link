//! Delay based flow window for `Stream` / `Bulk` (LEDBAT-like, RFC 6817).
//!
//! The window grows while the round trip of flow controlled chunks stays close to the
//! lowest one seen recently and shrinks when it rises: a rising delay means a queue is
//! building somewhere on the path (socket buffers, a router, a shared radio link), and
//! that queue would delay `Normal` / `RealTime` chunks and other applications (WebRTC).

use crate::runtime::{Duration, Instant};
use std::collections::VecDeque;

/// Queuing delay the window aims for.
const TARGET: Duration = Duration::from_millis(30);
/// Lower bound of the window (never below one chunk).
const MIN_WINDOW: usize = 32 * 1024;
/// The base delay is the minimum over `BASE_BUCKETS` buckets of `BASE_BUCKET` each,
/// so a route change is picked up within about a minute.
const BASE_BUCKET: Duration = Duration::from_secs(10);
const BASE_BUCKETS: usize = 6;
/// The current delay is the minimum of the last samples (filters jitter).
const CURRENT_SAMPLES: usize = 4;
/// Growth beyond the bytes actually in flight is limited (application limited senders).
const ALLOWED_INCREASE_CHUNKS: usize = 2;

pub(crate) struct DelayWindow {
    cwnd: usize,
    min: usize,
    max: usize,
    /// Growth unit in congestion avoidance: about one chunk per round trip.
    mss: usize,
    slow_start: bool,
    sent_total: u64,
    acked_total: u64,
    /// Send time of every chunk in flight, keyed by its cumulative end offset.
    in_flight: VecDeque<(u64, Instant)>,
    base: VecDeque<(Instant, Duration)>,
    current: VecDeque<Duration>,
}

impl DelayWindow {
    /// `max` is the configured flow window, `chunk_size` the growth unit (0: unchunked).
    pub(crate) fn new(max: usize, chunk_size: usize) -> Self {
        let min = MIN_WINDOW.max(chunk_size).min(max);
        Self {
            cwnd: min,
            min,
            max,
            mss: if chunk_size == 0 { min } else { chunk_size },
            slow_start: true,
            sent_total: 0,
            acked_total: 0,
            in_flight: VecDeque::new(),
            base: VecDeque::new(),
            current: VecDeque::new(),
        }
    }

    pub(crate) fn window(&self) -> usize {
        self.cwnd
    }

    pub(crate) fn on_sent(&mut self, len: usize, now: Instant) {
        self.sent_total = self.sent_total.saturating_add(len as u64);
        self.in_flight.push_back((self.sent_total, now));
    }

    /// The peer acknowledged `len` bytes; `in_flight` is the byte count before the ack.
    pub(crate) fn on_ack(&mut self, len: usize, in_flight: usize, now: Instant) {
        self.acked_total = self.acked_total.saturating_add(len as u64);
        let mut newest = None;
        while let Some(&(end, sent)) = self.in_flight.front() {
            if end > self.acked_total {
                break;
            }
            newest = Some(sent);
            self.in_flight.pop_front();
        }
        let Some(sent) = newest else {
            return;
        };
        let rtt = now.saturating_duration_since(sent);
        self.add_sample(rtt, now);
        self.adjust(len, in_flight, rtt);
    }

    /// Forget everything in flight (connection reset); the learned delays are kept.
    pub(crate) fn clear_in_flight(&mut self) {
        self.in_flight.clear();
        self.acked_total = self.sent_total;
    }

    fn add_sample(&mut self, rtt: Duration, now: Instant) {
        if self.current.len() == CURRENT_SAMPLES {
            self.current.pop_front();
        }
        self.current.push_back(rtt);
        match self.base.back_mut() {
            Some((start, min)) if now.saturating_duration_since(*start) < BASE_BUCKET => {
                *min = (*min).min(rtt);
            }
            _ => {
                if self.base.len() == BASE_BUCKETS {
                    self.base.pop_front();
                }
                self.base.push_back((now, rtt));
            }
        }
    }

    /// `latest` is already among the samples, so both minimums start from it.
    fn queuing_delay(&self, latest: Duration) -> Duration {
        let current = self.current.iter().copied().fold(latest, Duration::min);
        let base = self
            .base
            .iter()
            .map(|(_, d)| *d)
            .fold(latest, Duration::min);
        current.saturating_sub(base)
    }

    fn adjust(&mut self, acked: usize, in_flight: usize, latest: Duration) {
        let queuing = self.queuing_delay(latest);
        let target = TARGET.as_secs_f64();
        let ratio = queuing.as_secs_f64() / target;
        let cwnd = self.cwnd as f64;
        let next = if ratio > 1.0 {
            // Multiplicative decrease: up to half the window per round trip.
            self.slow_start = false;
            cwnd - acked as f64 * (ratio - 1.0).min(1.0) / 2.0
        } else if self.slow_start && ratio < 0.75 {
            cwnd + acked as f64
        } else {
            self.slow_start = false;
            cwnd + (1.0 - ratio) * acked as f64 * self.mss as f64 / cwnd
        };
        let mut next = next.max(0.0) as usize;
        if next > self.cwnd {
            // Do not grow a window the sender does not use.
            let cap = in_flight.saturating_add(ALLOWED_INCREASE_CHUNKS * self.mss);
            next = next.min(cap.max(self.cwnd));
        }
        self.cwnd = next.clamp(self.min, self.max);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CHUNK: usize = 16 * 1024;

    /// Send a full window and acknowledge it after `rtt`, one chunk per ack.
    fn round(w: &mut DelayWindow, now: &mut Instant, rtt: Duration) {
        let chunks = (w.window() / CHUNK).max(1);
        for _ in 0..chunks {
            w.on_sent(CHUNK, *now);
        }
        *now += rtt;
        for i in 0..chunks {
            w.on_ack(CHUNK, (chunks - i) * CHUNK, *now);
        }
    }

    #[test]
    fn grows_to_max_without_queuing() {
        let mut w = DelayWindow::new(512 * 1024, CHUNK);
        let mut now = Instant::now();
        assert_eq!(w.window(), MIN_WINDOW);
        for _ in 0..30 {
            round(&mut w, &mut now, Duration::from_millis(20));
        }
        assert_eq!(w.window(), 512 * 1024);
    }

    #[test]
    fn shrinks_when_delay_rises() {
        let mut w = DelayWindow::new(512 * 1024, CHUNK);
        let mut now = Instant::now();
        for _ in 0..30 {
            round(&mut w, &mut now, Duration::from_millis(20));
        }
        for _ in 0..10 {
            round(&mut w, &mut now, Duration::from_millis(200));
        }
        assert_eq!(w.window(), MIN_WINDOW);
    }

    #[test]
    fn application_limited_sender_does_not_inflate_the_window() {
        let mut w = DelayWindow::new(512 * 1024, CHUNK);
        let mut now = Instant::now();
        for _ in 0..50 {
            w.on_sent(CHUNK, now);
            now += Duration::from_millis(20);
            w.on_ack(CHUNK, CHUNK, now);
        }
        assert!(w.window() <= CHUNK * (1 + ALLOWED_INCREASE_CHUNKS));
    }

    #[test]
    fn tiny_configured_window_is_fixed() {
        let mut w = DelayWindow::new(8, 4);
        let now = Instant::now();
        w.on_sent(4, now);
        w.on_ack(4, 4, now + Duration::from_millis(500));
        assert_eq!(w.window(), 8);
    }
}
