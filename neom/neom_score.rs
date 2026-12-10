//! Admission uses end-to-end trace latency measured through each established session.
use std::collections::VecDeque;

#[derive(Default, Debug)]
pub struct Samples {
    values: VecDeque<u64>,
    pub smoothed: u64,
    pub jitter: u64,
}
impl Samples {
    pub fn observe(&mut self, ms: u64) {
        if let Some(previous) = self.values.back() {
            self.jitter = (3 * self.jitter + ms.abs_diff(*previous)) / 4;
            self.smoothed = (self.smoothed * 3 + ms) / 4;
        } else {
            self.smoothed = ms;
        }
        if self.values.len() == 32 { self.values.pop_front(); }
        self.values.push_back(ms);
    }
    pub fn min(&self) -> u64 { self.values.iter().min().copied().unwrap_or(0) }
    pub fn mean(&self) -> u64 { self.values.iter().sum::<u64>() / self.values.len().max(1) as u64 }
    pub fn p95(&self) -> u64 {
        let mut sorted: Vec<_> = self.values.iter().copied().collect();
        sorted.sort_unstable();
        sorted.get((sorted.len() * 95).div_ceil(100).saturating_sub(1)).copied().unwrap_or(0)
    }
    pub fn cost(&self) -> u64 { self.smoothed + self.jitter / 2 }
}

pub fn group(samples: &[(&Samples, bool)], limit: usize) -> Vec<usize> {
    let mut order: Vec<_> = (0..samples.len()).collect();
    order.sort_by_key(|&i| samples[i].0.cost().saturating_sub(if samples[i].1 { 5 } else { 0 }));
    let floor = samples.iter().map(|s| s.0.smoothed).min().unwrap_or(0);
    order.into_iter().filter(|&i| samples[i].0.smoothed <= floor + 35 + if samples[i].1 { 5 } else { 0 }).take(limit).collect()
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sample_window_expires_old_values() {
        let mut s=Samples::default();
        s.observe(999);
        for i in 1..=32 { s.observe(i); }
        assert_eq!((s.min(),s.mean(),s.p95()),(1,16,31));
    }

    #[test]
    fn short_group_remains_short() {
        let entries: Vec<_>=[100,111,115,300,340,500].into_iter().map(|ms| {
            let mut s=Samples::default(); s.observe(ms); s
        }).collect();
        let group=group(&entries.iter().map(|s|(s,false)).collect::<Vec<_>>(),6);
        assert_eq!(group,vec![0,1,2]);
    }

    #[test]
    fn coherent_group_and_sustained_replacement() {
        let mut m: Vec<_> = [100,105,110,115,120,125,350,400,500].into_iter().map(|v| {
            let mut s = Samples::default(); s.observe(v); s
        }).collect();
        let initial = group(&m.iter().map(|s| (s,false)).collect::<Vec<_>>(),6);
        assert_eq!(initial, vec![0,1,2,3,4,5]);
        for _ in 0..32 { m[0].observe(450); m[7].observe(95); }
        let next = group(&m.iter().enumerate().map(|(i,s)| (s,initial.contains(&i))).collect::<Vec<_>>(),6);
        assert_eq!(next.len(),6);
        assert!(next.contains(&7));
        assert!(!next.contains(&0));
    }
}
