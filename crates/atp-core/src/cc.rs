//! Congestion control primitives for ATP reliable streams.
//!
//! M1 uses a NewReno-style byte-counting controller with an RFC 6298 RTT/RTO
//! estimator and exponential backoff. This is the baseline; delay-based /
//! BBR-like pacing is planned for a later milestone.

/// NewReno-style congestion controller (byte-based).
#[derive(Debug, Clone)]
pub struct NewReno {
    mss: usize,
    cwnd: f64,
    ssthresh: f64,
    srtt_ms: Option<f64>,
    rttvar_ms: f64,
    rto_ms: f64,
    min_rto_ms: f64,
    max_rto_ms: f64,
}

impl NewReno {
    /// Create a controller with an initial window of 10 segments.
    pub fn new(mss: usize) -> Self {
        let mss = mss.max(1);
        Self {
            mss,
            cwnd: (10 * mss) as f64,
            ssthresh: f64::INFINITY,
            srtt_ms: None,
            rttvar_ms: 0.0,
            rto_ms: 500.0,
            min_rto_ms: 200.0,
            max_rto_ms: 60_000.0,
        }
    }

    pub fn mss(&self) -> usize {
        self.mss
    }

    /// Upper bound for cwnd (4 MiB) to keep the M1 PoC from building
    /// unbounded queues when the pipe is a single-threaded userspace loop.
    pub const MAX_CWND: f64 = 4.0 * 1024.0 * 1024.0;

    /// Current congestion window in bytes.
    pub fn cwnd(&self) -> usize {
        self.cwnd.max(self.mss as f64) as usize
    }

    /// Current retransmission timeout in milliseconds.
    pub fn rto_ms(&self) -> f64 {
        self.rto_ms
    }

    pub fn srtt_ms(&self) -> Option<f64> {
        self.srtt_ms
    }

    /// Feed an RTT sample (ms) and update SRTT/RTTVAR/RTO (RFC 6298).
    pub fn on_rtt(&mut self, sample_ms: f64) {
        let sample = sample_ms.max(0.0);
        match self.srtt_ms {
            None => {
                self.srtt_ms = Some(sample);
                self.rttvar_ms = sample / 2.0;
            }
            Some(srtt) => {
                let diff = (srtt - sample).abs();
                self.rttvar_ms = 0.75 * self.rttvar_ms + 0.25 * diff;
                self.srtt_ms = Some(0.875 * srtt + 0.125 * sample);
            }
        }
        self.reset_rto_to_estimate();
    }

    fn reset_rto_to_estimate(&mut self) {
        if let Some(srtt) = self.srtt_ms {
            let rto = srtt + (4.0 * self.rttvar_ms).max(10.0);
            self.rto_ms = rto.clamp(self.min_rto_ms, self.max_rto_ms);
        }
    }

    /// Called when `acked_bytes` of previously unacknowledged data are acknowledged.
    pub fn on_ack(&mut self, acked_bytes: usize, rtt_sample_ms: Option<f64>) {
        if let Some(sample) = rtt_sample_ms {
            self.on_rtt(sample);
        }
        let acked = acked_bytes as f64;
        if acked <= 0.0 {
            return;
        }
        if self.cwnd < self.ssthresh {
            // Slow start.
            self.cwnd += acked;
        } else {
            // Congestion avoidance: +MSS per RTT.
            self.cwnd += (self.mss as f64) * acked / self.cwnd;
        }
        self.cwnd = self.cwnd.min(Self::MAX_CWND);
    }

    /// Retransmission timeout: collapse cwnd and back off RTO.
    pub fn on_timeout(&mut self) {
        self.ssthresh = (self.cwnd / 2.0).max(2.0 * self.mss as f64);
        self.cwnd = self.mss as f64;
        self.rto_ms = (self.rto_ms * 2.0).min(self.max_rto_ms);
    }

    /// Fast retransmit (3 duplicate ACKs): halve cwnd.
    pub fn on_fast_retransmit(&mut self) {
        self.ssthresh = (self.cwnd / 2.0).max(2.0 * self.mss as f64);
        self.cwnd = self.ssthresh;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn slow_start_then_congestion_avoidance() {
        let mut cc = NewReno::new(1000);
        assert_eq!(cc.cwnd(), 10_000);
        // 10 ACKs of one MSS each in slow start double the window.
        for _ in 0..10 {
            cc.on_ack(1000, Some(10.0));
        }
        assert_eq!(cc.cwnd(), 20_000);
        assert!(cc.rto_ms() >= 200.0);
    }

    #[test]
    fn rto_backoff_and_recovery() {
        let mut cc = NewReno::new(1200);
        cc.on_ack(1200, Some(20.0));
        let rto = cc.rto_ms();
        cc.on_timeout();
        assert_eq!(cc.cwnd(), 1200);
        assert!(cc.rto_ms() >= rto * 1.9);
        cc.on_timeout();
        assert!(cc.rto_ms() <= 60_000.0);
    }

    #[test]
    fn fast_retransmit_halves_window() {
        let mut cc = NewReno::new(1000);
        for _ in 0..10 {
            cc.on_ack(1000, Some(5.0));
        }
        let before = cc.cwnd();
        cc.on_fast_retransmit();
        assert!(cc.cwnd() <= before / 2 + 2);
        assert!(cc.cwnd() >= 2 * 1000);
    }

    #[test]
    fn rtt_estimator_smooths_samples() {
        let mut cc = NewReno::new(1000);
        cc.on_rtt(100.0);
        assert_eq!(cc.srtt_ms(), Some(100.0));
        cc.on_rtt(200.0);
        let srtt = cc.srtt_ms().unwrap();
        assert!(srtt > 100.0 && srtt < 200.0);
        assert!(cc.rto_ms() >= 200.0);
    }
}
