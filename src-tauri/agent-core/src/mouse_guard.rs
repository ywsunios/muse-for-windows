use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

pub const HUMAN_IDLE_COOLDOWN: Duration = Duration::from_secs(2);
pub const MOVE_THRESHOLD_PX: i32 = 4;
pub const AGENT_SELF_TOLERANCE_PX: i32 = 24;
pub const AGENT_SELF_WINDOW: Duration = Duration::from_millis(350);
pub const DEFAULT_WAIT_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug)]
struct MouseGuardInner {
    last_observed: Option<(i32, i32)>,
    last_human_move_at: Option<Instant>,
    expected_agent_pos: Option<((i32, i32), Instant)>,
}

/// Tracks human mouse movement so the agent pauses input injection whenever
/// the user manually moves the mouse and resumes only after 2s of stillness.
#[derive(Clone, Debug)]
pub struct MouseGuard {
    cooldown: Duration,
    inner: Arc<Mutex<MouseGuardInner>>,
}

impl Default for MouseGuard {
    fn default() -> Self {
        Self::new(HUMAN_IDLE_COOLDOWN)
    }
}

impl MouseGuard {
    pub fn new(cooldown: Duration) -> Self {
        Self {
            cooldown,
            inner: Arc::new(Mutex::new(MouseGuardInner {
                last_observed: None,
                last_human_move_at: None,
                expected_agent_pos: None,
            })),
        }
    }

    /// Call immediately before the agent injects a mouse move/click at `pos`
    /// so the agent's own cursor jump is not misattributed as human activity.
    /// Intentionally leaves `last_observed` unchanged until the poller observes `pos`.
    pub fn mark_agent_move(&self, pos: (i32, i32), now: Instant) {
        let mut guard = self.inner.lock().unwrap();
        guard.expected_agent_pos = Some((pos, now));
    }

    /// Feed a newly polled cursor position. Returns `true` if human movement was detected.
    pub fn record_observed(&self, pos: (i32, i32), now: Instant) -> bool {
        let mut guard = self.inner.lock().unwrap();
        let Some(prev) = guard.last_observed else {
            guard.last_observed = Some(pos);
            return false;
        };

        let dx = (pos.0 - prev.0).abs();
        let dy = (pos.1 - prev.1).abs();
        if dx <= MOVE_THRESHOLD_PX && dy <= MOVE_THRESHOLD_PX {
            return false;
        }

        guard.last_observed = Some(pos);

        if let Some((exp, exp_at)) = guard.expected_agent_pos {
            if now.saturating_duration_since(exp_at) <= AGENT_SELF_WINDOW
                && (pos.0 - exp.0).abs() <= AGENT_SELF_TOLERANCE_PX
                && (pos.1 - exp.1).abs() <= AGENT_SELF_TOLERANCE_PX
            {
                guard.expected_agent_pos = None;
                return false;
            }
            if now.saturating_duration_since(exp_at) > AGENT_SELF_WINDOW {
                guard.expected_agent_pos = None;
            }
        }

        guard.last_human_move_at = Some(now);
        true
    }

    pub fn remaining_cooldown(&self, now: Instant) -> Duration {
        let guard = self.inner.lock().unwrap();
        match guard.last_human_move_at {
            Some(t) => self.cooldown.saturating_sub(now.saturating_duration_since(t)),
            None => Duration::ZERO,
        }
    }

    pub fn is_human_active(&self, now: Instant) -> bool {
        !self.remaining_cooldown(now).is_zero()
    }

    /// Blocks until the user has not moved the mouse for `cooldown` (default 2s).
    pub fn wait_until_idle<P, S>(
        &self,
        mut poll_pos: P,
        mut is_stopped: S,
        timeout: Duration,
    ) -> Result<(), &'static str>
    where
        P: FnMut() -> Option<(i32, i32)>,
        S: FnMut() -> bool,
    {
        let start = Instant::now();
        loop {
            if is_stopped() {
                return Err("STOPPED");
            }
            let now = Instant::now();
            if let Some(pos) = poll_pos() {
                self.record_observed(pos, now);
            }
            if self.remaining_cooldown(now).is_zero() {
                return Ok(());
            }
            if now.saturating_duration_since(start) >= timeout {
                return Err("USER_ACTIVE_TIMEOUT");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pauses_for_two_seconds_on_human_move_and_ignores_agent_move() {
        let g = MouseGuard::new(Duration::from_secs(2));
        let t0 = Instant::now();

        // First sample establishes baseline without triggering cooldown.
        assert!(!g.record_observed((100, 100), t0));
        assert_eq!(g.remaining_cooldown(t0), Duration::ZERO);

        // Agent marks its own jump -> pre-move poller sample at (100,100) then post-move sample at (501,400)
        // must both produce zero false-positive human cooldown.
        g.mark_agent_move((500, 400), t0);
        assert!(!g.record_observed((100, 100), t0 + Duration::from_millis(5)));
        assert!(!g.record_observed((501, 400), t0 + Duration::from_millis(20)));
        assert_eq!(g.remaining_cooldown(t0 + Duration::from_millis(20)), Duration::ZERO);

        // Human manually jerks mouse -> triggers 2s cooldown.
        let t_human = t0 + Duration::from_millis(100);
        assert!(g.record_observed((800, 600), t_human));
        assert!(g.is_human_active(t_human + Duration::from_millis(1900)));
        assert!(!g.is_human_active(t_human + Duration::from_millis(2001)));
    }
}
