//! Display-only nearest-rank bounds, one observation per completed round.
use std::time::Duration;

const EDGES: [u32; 23] = [
    1, 2, 3, 4, 5, 6, 8, 10, 12, 15, 18, 20, 25, 30, 35, 40, 50, 60, 70, 80, 100, 150, 250,
];
const SLICES: usize = 8;

#[derive(Default)]
struct Slice {
    epoch: u64,
    bins: [u16; 24],
    excluded: [u16; 3],
}
#[derive(Default)]
pub(super) struct Histogram {
    slices: [Slice; SLICES],
}
#[derive(Default, Clone, Debug)]
pub struct Tail {
    pub count: u32,
    pub p95: Option<(u32, Option<u32>)>,
    pub p99: Option<(u32, Option<u32>)>,
    pub excluded: [u32; 3],
    pub window_s: u64,
}
impl Histogram {
    pub fn record(&mut self, age: Duration, ms: Result<f64, usize>) {
        let epoch = age.as_secs() / 30;
        let slice = &mut self.slices[epoch as usize % SLICES];
        if slice.epoch != epoch {
            *slice = Slice {
                epoch,
                ..Default::default()
            };
        }
        let bucket = match ms {
            Ok(x) => &mut slice.bins[EDGES.partition_point(|&n| x > f64::from(n))],
            Err(i) => &mut slice.excluded[i],
        };
        *bucket = bucket.saturating_add(1);
    }
    pub fn read(&self, age: Duration) -> Tail {
        let age = age.as_secs();
        let mut bins = [0u32; 24];
        let mut excluded = [0u32; 3];
        for s in &self.slices {
            if (age / 30).saturating_sub(s.epoch) >= SLICES as u64 {
                continue;
            }
            for (n, v) in bins.iter_mut().zip(s.bins) {
                *n += u32::from(v);
            }
            for (n, v) in excluded.iter_mut().zip(s.excluded) {
                *n += u32::from(v);
            }
        }
        let count: u32 = bins.iter().sum();
        let rank = |pct: u32| {
            let mut sum = 0;
            let i = bins.iter().position(|v| {
                sum += v;
                sum >= (pct * count).div_ceil(100)
            })?;
            Some((if i == 0 { 0 } else { EDGES[i - 1] }, EDGES.get(i).copied()))
        };
        Tail {
            count,
            p95: if count >= 20 { rank(95) } else { None },
            p99: if count >= 100 { rank(99) } else { None },
            excluded,
            window_s: age.min(210 + age % 30),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn nearest_rank_and_suspend() {
        let mut h = Histogram::default();
        let now = Duration::ZERO;
        for i in 0..240 {
            h.record(now, Ok(if i < 235 { 1. } else { 80. }));
        }
        let t = h.read(now);
        assert_eq!(
            (t.count, t.p95, t.p99),
            (240, Some((0, Some(1))), Some((70, Some(80))))
        );
        assert_eq!(h.read(now + Duration::from_secs(240)).count, 0);
        for i in 0..30 {
            h.record(now + Duration::from_secs(300 + i * 3), Ok(300.));
        }
        let t = h.read(now + Duration::from_secs(390));
        assert_eq!((t.p95, t.p99), (Some((250, None)), None));
    }
}
