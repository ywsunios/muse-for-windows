use std::time::Duration;

#[derive(Debug, Clone)]
pub struct Backoff {
    attempt: u32,
    base: Duration,
    max: Duration,
}

impl Default for Backoff {
    fn default() -> Self {
        Self {
            attempt: 0,
            base: Duration::from_secs(1),
            max: Duration::from_secs(30),
        }
    }
}

impl Backoff {
    pub fn reset(&mut self) {
        self.attempt = 0;
    }

    pub fn next_delay(&mut self) -> Duration {
        let shift = self.attempt.min(5);
        let secs = self.base.as_secs().saturating_mul(1u64 << shift);
        let capped = Duration::from_secs(secs).min(self.max);
        self.attempt = self.attempt.saturating_add(1);

        // Add small pseudo-random jitter (0..400ms) using getrandom to avoid thundering herds.
        let mut buf = [0u8; 2];
        let _ = getrandom::getrandom(&mut buf);
        let jitter_ms = (u16::from_le_bytes(buf) % 400) as u64;
        (capped + Duration::from_millis(jitter_ms)).min(self.max)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_scales_and_caps_at_30s() {
        let mut b = Backoff::default();
        let d1 = b.next_delay();
        let d2 = b.next_delay();
        let d3 = b.next_delay();
        let d4 = b.next_delay();
        let d5 = b.next_delay();
        let d6 = b.next_delay();
        assert!(d1 >= Duration::from_secs(1) && d1 < Duration::from_secs(2));
        assert!(d2 >= Duration::from_secs(2) && d2 < Duration::from_secs(3));
        assert!(d3 >= Duration::from_secs(4) && d3 < Duration::from_secs(5));
        assert!(d4 >= Duration::from_secs(8) && d4 < Duration::from_secs(9));
        assert!(d5 >= Duration::from_secs(16) && d5 < Duration::from_secs(17));
        assert_eq!(d6, Duration::from_secs(30));

        b.reset();
        let d_reset = b.next_delay();
        assert!(d_reset < Duration::from_secs(2));
    }
}
