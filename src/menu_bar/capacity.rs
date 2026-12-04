//! Bounded observations of native startup-volume capacity, independent of scans.
use open_gdu::{growth, model::DAY};
use serde::{Deserialize, Serialize};

pub(crate) const HISTORY_INTERVAL: i64 = 15 * 60;
const HISTORY_LIMIT: usize = 384;
pub(super) const HISTORY_MAX_BYTES: usize = 96 * 1024;
pub(super) const HISTORY_FILE: &str = "menu-capacity.json";

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
pub(super) struct Sample {
    pub(super) time: i64,
    pub(super) uuid: [u8; 16],
    pub(super) total: u64,
    pub(super) available: u64,
    #[serde(default)]
    pub(super) free: Option<u64>,
}

impl Sample {
    pub(super) fn from_volume(time: i64, volume: &growth::Volume) -> Self {
        Self {
            time,
            uuid: volume.uuid,
            total: volume.total,
            available: volume.available,
            free: volume.free,
        }
    }

    pub(super) fn same_volume(&self, other: &Self) -> bool {
        self.uuid == other.uuid && self.total == other.total
    }

    pub(super) fn valid(&self) -> bool {
        self.time > 0
            && self.uuid != [0; 16]
            && growth::valid_capacity(self.total, self.available, self.free)
    }
}

pub(super) fn record(samples: &mut Vec<Sample>, current: &Sample) -> bool {
    if !current.valid() {
        return false;
    }
    let original_len = samples.len();
    samples.retain(|sample| {
        sample.valid()
            && (current.time.saturating_sub(30 * DAY)..=current.time).contains(&sample.time)
    });
    let was_sorted = samples.is_sorted_by_key(|s| s.time);
    if !was_sorted {
        samples.sort_by_key(|s| s.time);
    }
    // Keep fine detail for two days, then retain actual observations in six-hour buckets.
    // Legacy profiles may contain more than one startup volume.
    let fine_start = current.time.saturating_sub(2 * DAY);
    samples.dedup_by(|later, earlier| {
        later.same_volume(earlier)
            && (later.time == earlier.time
                || later.time < fine_start && later.time / (DAY / 4) == earlier.time / (DAY / 4))
    });
    let append = samples
        .iter()
        .rev()
        .find(|sample| sample.same_volume(current))
        .is_none_or(|s| current.time - s.time >= HISTORY_INTERVAL);
    if append {
        samples.push(current.clone());
    }
    samples.drain(..samples.len().saturating_sub(HISTORY_LIMIT));
    append || !was_sorted || samples.len() != original_len
}

pub(super) fn occupied_day_change(samples: &[Sample], current: &Sample) -> Option<i128> {
    if !current.valid() {
        return None;
    }
    let target = current.time.checked_sub(DAY)?;
    let free = current.free?;
    let baseline = samples
        .iter()
        .filter(|s| {
            s.same_volume(current)
                && s.valid()
                && s.free.is_some()
                && s.time.abs_diff(target) <= HISTORY_INTERVAL as u64 * 2
        })
        .min_by_key(|s| (s.time.abs_diff(target), std::cmp::Reverse(s.time)))?;
    Some(i128::from(baseline.free?) - i128::from(free))
}

pub(super) fn sparkline(samples: &[Sample], current: &Sample, range_days: i64) -> Vec<(i64, u64)> {
    if !current.valid() || !matches!(range_days, 1 | 7 | 30) {
        return Vec::new();
    }
    let since = current.time.saturating_sub(range_days * DAY);
    let mut points: Vec<_> = samples
        .iter()
        .filter(|s| s.valid() && s.same_volume(current) && (since..current.time).contains(&s.time))
        .map(|s| (s.time, s.available))
        .collect();
    points.sort_by_key(|point| point.0);
    points.dedup_by_key(|point| point.0);
    points.push((current.time, current.available));
    points
}

pub(super) fn capacity_forecast(samples: &[Sample], current: &Sample) -> Option<growth::Forecast> {
    let readings = sparkline(samples, current, 30);
    // A monitor that was switched off or asleep for days needs new evidence.
    let start = readings
        .windows(2)
        .rposition(|pair| pair[1].0 - pair[0].0 > DAY + DAY / 2)
        .map_or(0, |i| i + 1);
    growth::forecast_available(&readings[start..], 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(time: i64, available: u64) -> Sample {
        Sample {
            time,
            available,
            free: Some(available),
            total: 100,
            uuid: [1; 16],
        }
    }

    #[test]
    fn history_is_bounded_and_cannot_compare_other_volumes() {
        let noon = DAY * 3;
        let mut samples = vec![sample(noon - 3 * DAY, 10), sample(noon - DAY, 42)];
        assert!(record(&mut samples, &sample(noon, 22)));
        assert!(!record(&mut samples, &sample(noon + 60, 21)));
        assert_eq!(samples.len(), 2);
        assert_eq!(occupied_day_change(&samples, &sample(noon, 22)), Some(20));
        let other = Sample {
            uuid: [2; 16],
            ..sample(noon, 88)
        };
        assert_eq!(occupied_day_change(&samples, &other), None);
        assert!(record(&mut samples, &other));
        assert_eq!(samples.len(), 3);
        assert_eq!(occupied_day_change(&samples, &sample(noon, 22)), Some(20));
        assert_eq!(occupied_day_change(&samples, &other), None);
        assert_eq!(
            occupied_day_change(&samples, &sample(noon + DAY / 2, 22)),
            None
        );
    }

    #[test]
    fn rolling_history_keeps_real_samples_and_fits_the_disk_budget() {
        let current = sample(50 * DAY, 25);
        let mut rows = Vec::new();
        for at in (current.time - 35 * DAY..=current.time).step_by(HISTORY_INTERVAL as usize) {
            assert!(record(&mut rows, &sample(at, 25)));
        }
        assert!(rows.len() <= HISTORY_LIMIT);
        let month = sparkline(&rows, &current, 30);
        assert_eq!(month[0].0, current.time - 30 * DAY);
        assert_eq!(month.last(), Some(&(current.time, 25)));
        assert!(month.windows(2).all(|pair| pair[0].0 < pair[1].0));
        assert_eq!(sparkline(&rows, &current, 1).len(), 97);
        for p in &month {
            assert_eq!(p.0 % HISTORY_INTERVAL, 0);
            assert_eq!(p.1, 25);
        }
        let maximum = Sample {
            time: i64::MAX,
            uuid: [255; 16],
            total: u64::MAX,
            available: u64::MAX,
            free: Some(u64::MAX),
        };
        assert!(
            serde_json::to_vec(&vec![maximum; HISTORY_LIMIT])
                .unwrap()
                .len()
                <= HISTORY_MAX_BYTES
        );
        let mut dense: Vec<_> = (0..500).map(|i| sample(current.time - i, 25)).collect();
        assert!(record(&mut dense, &current));
        assert_eq!(dense.len(), HISTORY_LIMIT);
        assert_eq!(dense.last().unwrap().time, current.time);
        assert!(!record(&mut dense, &current));
    }

    #[test]
    fn chart_and_daily_deltas_ignore_invalid_or_incompatible_readings() {
        let current = Sample {
            free: Some(50),
            ..sample(40 * DAY, 30)
        };
        let yesterday = current.time - DAY;
        let legacy = Sample {
            free: None,
            ..sample(yesterday, 20)
        };
        let physical = Sample {
            free: Some(78),
            ..sample(yesterday + 60, 10)
        };
        let mut rows = vec![
            sample(current.time + 60, 1),
            Sample {
                total: 99,
                ..sample(yesterday, 1)
            },
            Sample {
                uuid: [2; 16],
                ..sample(yesterday, 1)
            },
            Sample {
                free: Some(1),
                ..sample(yesterday, 99)
            },
            physical.clone(),
            legacy.clone(),
            sample(current.time, 1),
        ];
        assert_eq!(occupied_day_change(&rows, &current), Some(28));
        assert_eq!(occupied_day_change(&[legacy], &current), None);
        assert_eq!(
            sparkline(&rows, &current, 1),
            [(yesterday, 20), (physical.time, 10), (current.time, 30)]
        );
        assert!(record(&mut rows, &current));
        assert!(rows.iter().all(Sample::valid));
        let bad = Sample {
            free: Some(101),
            ..current
        };
        assert!(sparkline(&rows, &bad, 30).is_empty());
        assert_eq!(occupied_day_change(&rows, &bad), None);
        assert!(!record(&mut rows, &bad));
    }

    #[test]
    fn exhaustion_estimate_requires_recent_sustained_same_volume_decline() {
        let mut rows: Vec<_> = (0..=10)
            .map(|day| Sample {
                total: 100 << 30,
                available: (30 - 2 * day as u64) << 30,
                free: None,
                ..sample((day + 1) * DAY, 0)
            })
            .collect();
        let current = rows.pop().unwrap();
        let estimate = capacity_forecast(&rows, &current).unwrap();
        assert_eq!(estimate.central_days, 5.0);
        assert!(estimate.earliest_days < 5.0 && estimate.latest_days > 5.0);
        assert!(capacity_forecast(&rows[5..], &current).is_none());
        let later = Sample {
            time: current.time + 2 * DAY,
            ..current.clone()
        };
        assert!(capacity_forecast(&rows, &later).is_none());
        let recovered = Sample {
            available: 35 << 30,
            ..current.clone()
        };
        assert!(capacity_forecast(&rows, &recovered).is_none());
        let new_volume = Sample {
            uuid: [3; 16],
            ..current
        };
        assert!(capacity_forecast(&rows, &new_volume).is_none());
    }
}
