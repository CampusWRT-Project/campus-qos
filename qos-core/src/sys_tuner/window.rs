//! Use the same poll boundaries as /proc/stat, checking each intervening
//! TC delta so that a reset hidden by later traffic cannot look like idle.
use super::{topology::CpuLoad, Coverage};
use qos_common::GlobalState;

#[derive(Default)]
pub(super) struct Window {
    last: Option<(u64, [u64; 5])>,
    sums: [u64; 3],
    elapsed: u64,
    continuous: bool,
}

impl Window {
    pub fn push(&mut self, at: u64, g: &GlobalState, coverage: Coverage) {
        let valid = coverage == Coverage::Complete;
        let counters = [
            g.total_rx_pkts,
            g.total_tx_pkts,
            g.total_dl_dropped,
            g.total_ul_dropped,
            g.total_bypassed_local,
        ];
        let Some((then, prev)) = self.last.replace((at, counters)) else {
            self.continuous = valid;
            return;
        };
        let dt = at.saturating_sub(then);
        self.continuous &= valid && (500..=2000).contains(&dt);
        self.elapsed = self.elapsed.saturating_add(dt);
        for (i, (a, b)) in counters.into_iter().zip(prev).enumerate() {
            let sum = &mut self.sums[i / 2];
            if let Some(total) = a.checked_sub(b).and_then(|n| sum.checked_add(n)) {
                *sum = total;
            } else {
                self.continuous = false;
                self.elapsed = 0;
                self.sums = [0; 3];
                return;
            }
        }
    }
    pub fn close(&mut self, dt: f64) -> (Option<[u64; 3]>, bool) {
        let complete = self.continuous && (self.elapsed as f64 - dt * 1000.).abs() <= 250.;
        let rates =
            (self.elapsed > 0).then(|| self.sums.map(|n| n.saturating_mul(1000) / self.elapsed));
        self.sums = [0; 3];
        self.elapsed = 0;
        self.continuous = true;
        (rates, complete)
    }
}

pub(super) fn peaks(cpus: &[usize], loads: &[CpuLoad]) -> Option<(f64, f64)> {
    if cpus.is_empty()
        || loads.len() != cpus.len()
        || !cpus.iter().all(|&id| loads.iter().any(|l| l.cpu_id == id))
    {
        return None;
    }
    Some((
        loads.iter().map(|l| l.busy_pct).reduce(f64::max)?,
        loads.iter().map(|l| l.softirq_pct).reduce(f64::max)?,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rotated_bursts_and_missing_cpu() {
        for quiet in 1..=5 {
            let mut w = Window::default();
            let mut g = GlobalState::default();
            w.push(0, &g, Coverage::Complete);
            for i in 1..=5 {
                if i != quiet {
                    g.total_tx_pkts += 2000;
                    g.total_ul_dropped += 18000;
                }
                g.total_bypassed_local += 3;
                w.push(i * 1000, &g, Coverage::Complete);
            }
            let (rates, ok) = w.close(5.);
            assert!(ok);
            let [admitted, rejected, bypass] = rates.unwrap();
            assert_eq!(
                (admitted, rejected, admitted + rejected, bypass),
                (1600, 14400, 16000, 3)
            );
            w.push(6000, &GlobalState::default(), Coverage::Complete);
            assert!(!w.close(5.).1);
        }
        assert_eq!(peaks(&[0], &[]), None);
        assert_eq!(peaks(&[], &[]), None);
        println!("all five rotations: admitted=1600 rejected=14400 total=16000 bypass=3, missing CPU unknown");
    }
}

#[cfg(test)]
mod isolated {
    use super::*;
    use crate::sys_tuner::{AdaptiveTuner, BudgetProfile, GameActivity, POLL_INTERVAL};
    use std::fs;

    #[test]
    #[ignore = "requires private tmpfs replacements for /sys, /proc/sys and /proc/irq"]
    fn missing_cpu_clears_dwell_but_allows_protection() {
        assert_ne!(
            fs::read_link("/proc/self/ns/mnt").unwrap(),
            fs::read_link("/proc/1/ns/mnt").unwrap()
        );
        let mounts = fs::read_to_string("/proc/self/mountinfo").unwrap();
        for dir in ["/sys", "/proc/sys", "/proc/irq"] {
            assert!(mounts
                .lines()
                .any(|line| line.split_whitespace().nth(4) == Some(dir)
                    && line.contains(" - tmpfs qos-tuner-test ")));
        }
        assert!(fs::read_to_string("/proc/stat").unwrap().is_empty());
        let mut tuner = AdaptiveTuner::init();
        let seed = tuner.prev_poll_at.unwrap();
        let mut gs = GlobalState::default();
        tuner.budget_profile = BudgetProfile::HighThroughput;
        tuner.rps_active = true;
        tuner.budget_low_since = Some(seed);
        tuner.rps_idle_since = Some(seed);
        for i in 0..=5 {
            if i == 5 {
                tuner.prev_poll_at = Some(seed - POLL_INTERVAL);
            }
            tuner.tick(i * 1000, &gs, Coverage::Complete, GameActivity::Idle);
        }
        assert!(!tuner.cpu_valid);
        assert!(tuner.budget_low_since.is_none() && tuner.rps_idle_since.is_none());
        assert!(tuner.rps_active);
        assert_eq!(tuner.budget_profile, BudgetProfile::HighThroughput);
        tuner.budget_profile = BudgetProfile::LowLatency;
        for i in 6..=10 {
            if i == 10 {
                tuner.prev_poll_at = Some(seed - POLL_INTERVAL);
            } else {
                gs.total_tx_pkts += 2000;
                gs.total_ul_dropped += 18000;
            }
            tuner.tick(i * 1000, &gs, Coverage::Complete, GameActivity::Idle);
        }
        assert_eq!(tuner.budget_profile, BudgetProfile::HighThroughput);
        assert_eq!(tuner.packets, Some([1600, 14400, 0]));
        tuner.budget_low_since = Some(seed);
        tuner.rps_idle_since = Some(seed);
        tuner.pause();
        assert!(tuner.budget_low_since.is_none() && tuner.rps_idle_since.is_none());
        println!("empty /proc/stat: no idle dwell, 16k pps still raised budget, pressure cleared both timers");
    }
}
