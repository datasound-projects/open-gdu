//! Storage history uses GDU measurements. Native volume samples establish
//! comparable roots and track available capacity independently of the index.
#[cfg(target_os = "macos")]
pub mod watch;
use crate::{history::Snapshot, model::DAY};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Volume {
    pub uuid: [u8; 16],
    pub inode: u64,
    pub birth: (i64, u32),
    #[serde(skip)]
    pub(crate) device: u64,
    #[serde(skip)]
    pub mount: PathBuf,
    pub total: u64,
    pub available: u64,
    /// Blocks physically free, including space reserved from ordinary writers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub free: Option<u64>,
    #[serde(skip)]
    pub important: Option<u64>,
}

/// The writable startup APFS volume on supported versions of macOS.
#[cfg(target_os = "macos")]
pub const STARTUP_DATA_MOUNT: &str = "/System/Volumes/Data";

/// Native ordinary-writer availability cannot exceed physically free blocks.
pub fn valid_capacity(total: u64, available: u64, free: Option<u64>) -> bool {
    let free = free.unwrap_or(total);
    total > 0 && available <= free && free <= total
}

// Keep the scan and its other volumes when a stored measurement is inconsistent.
pub(crate) fn read_capacities<'de, D: serde::Deserializer<'de>>(
    reader: D,
) -> Result<Vec<Option<Volume>>, D::Error> {
    let mut volumes = Vec::<Option<Volume>>::deserialize(reader)?;
    for v in &mut volumes {
        *v = v
            .take()
            .filter(|v| valid_capacity(v.total, v.available, v.free));
    }
    Ok(volumes)
}

impl Volume {
    pub fn same_root(&self, other: &Self) -> bool {
        self.uuid == other.uuid && self.inode == other.inode && self.birth == other.birth
    }
}

#[cfg(target_os = "macos")]
pub fn volume(path: &Path) -> Option<Volume> {
    use std::{
        ffi::{CStr, OsStr},
        os::{
            fd::AsRawFd,
            unix::{ffi::OsStrExt, fs::MetadataExt},
        },
    };
    if crate::platform::cloud_location(path) {
        return None;
    }
    let (file, meta) = crate::platform::open_metadata(path).ok()?;
    if !meta.is_dir() {
        return None;
    }
    let fd = file.as_raw_fd();
    let mut query = libc::attrlist {
        bitmapcount: 5,
        reserved: 0,
        commonattr: 0,
        volattr: libc::ATTR_VOL_INFO | libc::ATTR_VOL_UUID,
        dirattr: 0,
        fileattr: 0,
        forkattr: 0,
    };
    let mut result = [0u8; 20];
    // The requested fixed layout is the 32-bit length and a 16-byte UUID.
    let status = unsafe {
        libc::fgetattrlist(
            fd,
            (&raw mut query).cast(),
            result.as_mut_ptr().cast(),
            result.len(),
            0,
        )
    };
    if status != 0 || u32::from_ne_bytes(result[..4].try_into().ok()?) != 20 {
        return None;
    }
    let uuid: [u8; 16] = result[4..].try_into().ok()?;
    if uuid == [0; 16] {
        return None;
    }
    let stat = crate::platform::filesystem(&file).ok()?;
    let total = stat.f_blocks.checked_mul(u64::from(stat.f_bsize))?;
    let free = stat.f_bfree.checked_mul(u64::from(stat.f_bsize))?;
    let available = stat.f_bavail.checked_mul(u64::from(stat.f_bsize))?;
    if stat.f_flags & libc::MNT_LOCAL as u32 == 0 || !valid_capacity(total, available, Some(free)) {
        return None;
    }
    let mount = stat.f_mntonname.map(|ch| ch as u8);
    let mount = CStr::from_bytes_until_nul(&mount)
        .map(|name| PathBuf::from(OsStr::from_bytes(name.to_bytes())))
        .unwrap_or_default();
    Some(Volume {
        uuid,
        inode: meta.ino(),
        birth: birth(&meta)?,
        device: meta.dev(),
        mount,
        total,
        available,
        free: Some(free),
        important: None,
    })
}

/// MNT_NOWAIT only reads the kernel's mount table. A restored local path may
/// now be covered by an offline network mount or an automounter.
#[cfg(target_os = "macos")]
fn local_capacity_path(path: &Path) -> bool {
    use std::{
        ffi::{CStr, OsStr},
        os::unix::ffi::OsStrExt,
        ptr,
    };
    if path == Path::new("/") || path == Path::new("/System/Volumes/Data") {
        return true;
    }
    unsafe extern "C" {
        #[cfg_attr(target_arch = "x86_64", link_name = "getmntinfo_r_np$INODE64")]
        fn getmntinfo_r_np(mounts: *mut *mut libc::statfs, flags: i32) -> i32;
    }
    let mut mounts = ptr::null_mut();
    let count = unsafe { getmntinfo_r_np(&mut mounts, libc::MNT_NOWAIT) };
    if count <= 0 || mounts.is_null() {
        return false;
    }
    // macOS returns count initialized records in one caller-owned allocation.
    let local = unsafe { std::slice::from_raw_parts(mounts, count as usize) }
        .iter()
        .filter_map(|s| {
            let name = unsafe { CStr::from_ptr(s.f_mntonname.as_ptr()) }.to_bytes();
            let kind = unsafe { CStr::from_ptr(s.f_fstypename.as_ptr()) };
            let local = s.f_flags & libc::MNT_LOCAL as u32 != 0 && kind != c"autofs";
            path.starts_with(OsStr::from_bytes(name))
                .then_some((name.len(), local))
        })
        .max_by_key(|(length, _)| *length)
        .is_some_and(|(_, local)| local);
    unsafe { libc::free(mounts.cast()) };
    local
}

/// Foundation separately estimates what macOS could supply for an important write.
/// Keep this policy query off scanning, identity checks and historical comparisons.
#[cfg(target_os = "macos")]
pub fn live_volume(path: &Path, estimate: bool) -> Option<Volume> {
    use objc2_foundation::{NSNumber, NSURL, NSURLVolumeAvailableCapacityForImportantUsageKey};
    if !local_capacity_path(path) {
        return None;
    }
    let mut v = volume(path)?;
    if !estimate {
        return Some(v);
    }
    v.important = objc2::rc::autoreleasepool(|_| {
        let url = NSURL::from_directory_path(&v.mount)?;
        let mut value = None;
        // The documented type for this key is NSNumber. A missing key is valid.
        unsafe {
            url.getResourceValue_forKey_error(
                &mut value,
                NSURLVolumeAvailableCapacityForImportantUsageKey,
            )
        }
        .ok()?;
        u64::try_from(value?.downcast_ref::<NSNumber>()?.longLongValue())
            .ok()
            .filter(|n| *n <= v.total)
    });
    Some(v)
}

#[cfg(target_os = "macos")]
pub(crate) fn birth(meta: &std::fs::Metadata) -> Option<(i64, u32)> {
    let value = meta
        .created()
        .ok()?
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?;
    Some((i64::try_from(value.as_secs()).ok()?, value.subsec_nanos()))
}

#[cfg(not(target_os = "macos"))]
pub fn volume(_: &Path) -> Option<Volume> {
    None
}

#[derive(Clone, Copy, Debug, Serialize)]
pub struct Window {
    pub days: u32,
    pub observed_days: f64,
    pub allocated_delta: i128,
    pub percent: Option<f64>,
}

#[derive(Debug, Serialize)]
pub struct Forecast {
    pub threshold_bytes: u64,
    pub central_days: f64,
    pub earliest_days: f64,
    pub latest_days: f64,
    pub samples: usize,
}

#[derive(Debug, Serialize)]
pub struct Trend {
    pub windows: Vec<Window>,
    pub unusual_growth: bool,
    pub recurring_growth: bool,
    pub forecast: Option<Forecast>,
}

/// Points are scoped, deduplicated measurements ordered by observation time.
pub fn series<'a>(reference: &Snapshot, saved: &'a [Snapshot]) -> Vec<(usize, &'a Snapshot)> {
    let mut chosen = saved
        .iter()
        .enumerate()
        .filter(|(_, sample)| {
            reference.same_scope(sample) == Some(true) && sample.time <= reference.time
        })
        .collect::<Vec<_>>();
    chosen.sort_by_key(|(_, s)| s.time);
    chosen.dedup_by_key(|(_, s)| s.time);
    if chosen.len() > 120 {
        chosen.drain(..chosen.len() - 120);
    }
    chosen
}

/// A live or explicitly selected observation owns its timestamp in the chart and forecast.
pub fn trend_series<'a>(
    reference: &'a Snapshot,
    selected: Option<usize>,
    saved: &'a [Snapshot],
) -> Vec<(Option<usize>, &'a Snapshot)> {
    let mut points = series(reference, saved)
        .into_iter()
        .filter(|(_, s)| s.time < reference.time)
        .map(|(i, s)| (Some(i), s))
        .collect::<Vec<_>>();
    points.push((selected, reference));
    points
}

/// Prefer verified observations, then the newest compatible earlier scan.
/// For tied times use the first catalog entry, as the time series does.
pub fn latest_baseline(reference: &Snapshot, saved: &[Snapshot]) -> Option<usize> {
    saved
        .iter()
        .enumerate()
        .filter(|(_, sample)| sample.time < reference.time)
        .filter_map(|(i, sample)| {
            reference
                .same_scope(sample)
                .map(|verified| (verified, sample.time, std::cmp::Reverse(i)))
        })
        .max()
        .map(|(_, _, i)| i.0)
}

pub fn analyse(points: &[&Snapshot], volume_index: usize, threshold: u64) -> Option<Trend> {
    let last = *points.last()?;
    let windows = [1, 7, 30]
        .into_iter()
        .filter_map(|days| {
            let target = last.time.checked_sub(i64::from(days) * DAY)?;
            let old = *points.iter().rev().find(|s| s.time <= target)?;
            let observed_days = days_between(old.time, last.time);
            // A point from several periods ago cannot represent a daily/weekly change.
            if observed_days > f64::from(days) * 1.5 {
                return None;
            }
            let delta = i128::from(last.bytes) - i128::from(old.bytes);
            Some(Window {
                days,
                observed_days,
                allocated_delta: delta,
                percent: (old.bytes != 0).then(|| 100.0 * delta as f64 / old.bytes as f64),
            })
        })
        .collect();

    let allocation = |s: &Snapshot| Some(s.bytes);
    let rates = rates(points, allocation, 1.0);
    let mut unusual_growth = false;
    let mut recurring_growth = false;
    if rates.len() >= 6 {
        let minimum_delta = (64 << 20) as f64;
        if let Some([previous, current]) = points.last_chunk::<2>()
            && let Some(latest) = interval_rate(previous, current, allocation, 1.0)
        {
            let (center, spread) = median_and_deviation(&rates[..rates.len() - 1]);
            unusual_growth =
                latest > center + (4.5 * spread).max(minimum_delta) && latest > minimum_delta;
        }
        recurring_growth =
            rates.iter().filter(|&&r| r >= minimum_delta).count() * 4 >= rates.len() * 3;
    }
    Some(Trend {
        windows,
        unusual_growth,
        recurring_growth,
        forecast: forecast(points, volume_index, threshold),
    })
}

fn days_between(earlier: i64, later: i64) -> f64 {
    later.saturating_sub(earlier) as f64 / DAY as f64
}

fn rates(points: &[&Snapshot], metric: impl Fn(&Snapshot) -> Option<u64>, sign: f64) -> Vec<f64> {
    points
        .windows(2)
        .filter_map(|pair| interval_rate(pair[0], pair[1], &metric, sign))
        .collect()
}

fn interval_rate(
    old: &Snapshot,
    new: &Snapshot,
    metric: impl Fn(&Snapshot) -> Option<u64>,
    sign: f64,
) -> Option<f64> {
    let days = days_between(old.time, new.time);
    if !(0.25..=45.0).contains(&days) {
        return None;
    }
    let delta = i128::from(metric(new)?) - i128::from(metric(old)?);
    Some(sign * delta as f64 / days)
}

fn median(values: &mut [f64]) -> f64 {
    values.sort_unstable_by(f64::total_cmp);
    let middle = values.len() / 2;
    (values[middle] + values[(values.len() - 1) / 2]) * 0.5
}

fn median_and_deviation(values: &[f64]) -> (f64, f64) {
    let center = median(&mut values.to_vec());
    let mut deviations = values
        .iter()
        .map(|n| (n - center).abs())
        .collect::<Vec<_>>();
    (center, 1.4826 * median(&mut deviations))
}

fn forecast(points: &[&Snapshot], volume_index: usize, threshold: u64) -> Option<Forecast> {
    // A long gap starts a new observation period. Never project a stale decline.
    let start = points
        .windows(2)
        .rposition(|pair| days_between(pair[0].time, pair[1].time) > 45.0)
        .map_or(0, |i| i + 1);
    let points = &points[start..];
    let first = *points.first()?;
    let original = first.capacity.get(volume_index)?.as_ref()?;
    let readings = points
        .iter()
        .map(|s| {
            let volume = s.capacity.get(volume_index)?.as_ref()?;
            (original.same_root(volume)
                && original.total == volume.total
                && valid_capacity(volume.total, volume.available, volume.free))
            .then_some((s.time, volume.available))
        })
        .collect::<Option<Vec<_>>>()?;
    forecast_available(&readings, threshold)
}

/// Estimate from chronological, comparable observations of available capacity.
pub fn forecast_available(readings: &[(i64, u64)], threshold: u64) -> Option<Forecast> {
    let first = *readings.first()?;
    let available = readings.last()?.1;
    let remaining = available.checked_sub(threshold)?;
    if remaining == 0
        || available >= first.1
        || !readings.windows(2).all(|pair| pair[0].0 < pair[1].0)
    {
        return None;
    }
    // Combine closely spaced observations until a rate can be measured.
    let mut previous = first;
    let mut declines = Vec::new();
    for &sample in &readings[1..] {
        let days = days_between(previous.0, sample.0);
        if days >= 0.25 {
            declines.push((i128::from(previous.1) - i128::from(sample.1)) as f64 / days);
            previous = sample;
        }
    }
    let span = days_between(first.0, previous.0);
    if span < 7.0
        || declines.len() < 5
        || declines.iter().filter(|&&r| r > 0.0).count() * 4 < declines.len() * 3
    {
        return None;
    }
    let (typical, deviation) = median_and_deviation(&declines);
    let spread = (2.0 * deviation).max(typical * 0.15);
    if typical <= spread || typical < (8 << 20) as f64 {
        return None;
    }
    let latest_days = remaining as f64 / (typical - spread);
    if latest_days > 180.0 || latest_days > 4.0 * span {
        return None;
    }
    Some(Forecast {
        threshold_bytes: threshold,
        central_days: remaining as f64 / typical,
        earliest_days: remaining as f64 / (typical + spread),
        latest_days,
        samples: declines.len() + 1,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn point(day: i64, allocated: u64, available: u64) -> Snapshot {
        Snapshot {
            time: day * DAY,
            bytes: allocated,
            capacity: vec![Some(Volume {
                uuid: [1; 16],
                inode: 2,
                birth: (10, 0),
                device: 0,
                mount: PathBuf::new(),
                total: 100 << 30,
                available,
                free: Some(available),
                important: None,
            })],
            ..Snapshot::default()
        }
    }

    #[cfg(target_os = "macos")]
    #[test]
    #[ignore = "runs on the isolated runner's disposable APFS image"]
    fn live_capacity_matches_native_blocks_after_a_write() {
        use std::{fs::File, io::Read, process::Command};

        let mount = PathBuf::from(std::env::var_os("OPEN_GDU_TRASH_TEST_VOLUME").unwrap());
        assert_eq!(
            std::fs::read(mount.join(".open-gdu-test-volume")).unwrap(),
            b"disposable APFS fixture\n"
        );
        let sample = || {
            let reading = live_volume(&mount, false).unwrap();
            let native = Command::new("/usr/bin/python3")
                .args(["-c", "import os,sys; v=os.statvfs(sys.argv[1]); print(*(n*v.f_frsize for n in (v.f_blocks,v.f_bfree,v.f_bavail)))"])
                .arg(&mount)
                .output()
                .unwrap();
            assert!(native.status.success());
            let values = String::from_utf8(native.stdout).unwrap();
            let blocks: Vec<u64> = values
                .split_whitespace()
                .map(|n| n.parse().unwrap())
                .collect();
            assert_eq!(reading.mount, mount);
            assert_eq!(reading.total, blocks[0]);
            // APFS can commit metadata between the two independent samples.
            assert!(reading.free.unwrap().abs_diff(blocks[1]) <= 1 << 20);
            assert!(reading.available.abs_diff(blocks[2]) <= 1 << 20);
            reading
        };
        let before = sample();
        let mut file = tempfile::NamedTempFile::new_in(&mount).unwrap();
        let mut bytes = File::open("/dev/urandom").unwrap().take(8 << 20);
        assert_eq!(std::io::copy(&mut bytes, &mut file).unwrap(), 8 << 20);
        file.as_file().sync_all().unwrap();
        let after = sample();
        assert!(after.same_root(&before));
        assert!(before.available.saturating_sub(after.available) >= 6 << 20);
    }

    #[test]
    fn baseline_is_earlier_and_prefers_verified_scope() {
        let sample = |day| Snapshot {
            roots: vec!["/synthetic-scope".into()],
            configuration: Some("test policy".to_owned()),
            complete: true,
            ..point(day, 1 << 30, 6 << 30)
        };
        let reference = sample(40);
        let mut legacy = sample(39);
        legacy.configuration = None;
        let mut other_volume = sample(38);
        other_volume.capacity[0].as_mut().unwrap().uuid = [2; 16];
        let candidates = [sample(41), sample(40), other_volume, legacy, sample(10)];
        assert_eq!(latest_baseline(&reference, &candidates), Some(4));
        assert_eq!(latest_baseline(&reference, &candidates[..4]), Some(3));
        assert_eq!(latest_baseline(&reference, &candidates[..3]), None);
        let trend = analyse(&[&candidates[4], &reference], 0, 5 << 30).unwrap();
        assert_eq!(trend.windows[0].days, 30);
        assert_eq!(trend.windows[0].percent, Some(0.0));
    }

    #[test]
    fn tied_observations_choose_one_baseline_and_honor_the_selected_endpoint() {
        let sample = |day, bytes| Snapshot {
            roots: vec!["/scope".into()],
            configuration: Some("fixture".to_owned()),
            complete: true,
            ..point(day, bytes, 6 << 30)
        };
        let current = sample(10, 500);
        let saved = [
            sample(9, 100),
            sample(10, 300),
            sample(9, 200),
            sample(10, 400),
        ];
        assert_eq!(latest_baseline(&current, &saved), Some(0));
        for (reference, id, expected) in [(&current, None, 500), (&saved[3], Some(3), 400)] {
            let series = trend_series(reference, id, &saved);
            assert_eq!(series.len(), 2);
            assert_eq!((series[0].0, series[0].1.bytes), (Some(0), 100));
            assert_eq!((series[1].0, series[1].1.bytes), (id, expected));
        }
    }

    #[test]
    fn stored_volumes_preserve_legacy_and_full_readings_and_exclude_contradictions() {
        let mut sample = point(0, 0, 0);
        let base = sample.capacity[0].as_ref().unwrap();
        sample.capacity = [
            (0, 0, None),
            (100, 110, None),
            (100, 5, Some(4)),
            (100, 0, Some(101)),
            (100, 0, Some(0)),
            (100, 0, Some(5)),
            (100, 70, None),
        ]
        .map(|(total, available, free)| {
            Some(Volume {
                total,
                available,
                free,
                ..base.clone()
            })
        })
        .to_vec();
        let restored: Snapshot =
            serde_json::from_slice(&serde_json::to_vec(&sample).unwrap()).unwrap();
        assert_eq!(restored.capacity.len(), 7);
        assert!(restored.capacity[..4].iter().all(Option::is_none));
        assert!(restored.capacity[4..].iter().all(Option::is_some));
        assert_eq!(restored.capacity[6].as_ref().unwrap().free, None);

        let mut samples = (0..=9)
            .map(|d| point(d, 1, (20 - d as u64) << 30))
            .collect::<Vec<_>>();
        let forecast = |points: &[Snapshot]| {
            analyse(&points.iter().collect::<Vec<_>>(), 0, 5 << 30)
                .unwrap()
                .forecast
        };
        assert!(forecast(&samples).is_some());
        samples[4].capacity[0].as_mut().unwrap().free = Some(0);
        assert!(forecast(&samples).is_none());
    }

    #[test]
    fn forecast_requires_recent_contiguous_observations() {
        let mut points = (0..=5)
            .map(|d| point(d, 1, (45 - d as u64) << 30))
            .collect::<Vec<_>>();
        let current = point(370, 1, 22 << 30);
        let mut shortly_after = current.clone();
        shortly_after.time += 60;
        points.extend([current, shortly_after]);
        assert!(forecast(&points.iter().collect::<Vec<_>>(), 0, 5 << 30).is_none());
        for d in 1..=7 {
            points.push(point(370 + d, 1, (22 - d as u64) << 30));
        }
        let estimate = forecast(&points.iter().collect::<Vec<_>>(), 0, 5 << 30).unwrap();
        assert_eq!(estimate.samples, 8);
        assert_eq!(estimate.central_days, 10.0);
    }

    #[test]
    fn windows_anomalies_and_forecast_use_observed_days_and_available_bytes() {
        let mut samples = (0..=10)
            .map(|day| {
                point(
                    day,
                    (1 << 30) + (day as u64) * (20 << 20),
                    (30 - 2 * day as u64) << 30,
                )
            })
            .collect::<Vec<_>>();
        samples[10].bytes += 3 << 30;
        let points: Vec<_> = samples.iter().collect();
        let trend = analyse(&points, 0, 5 << 30).unwrap();
        assert_eq!(
            trend.windows.iter().map(|w| w.days).collect::<Vec<_>>(),
            [1, 7]
        );
        assert_eq!(trend.windows[0].allocated_delta, (3 << 30) + (20 << 20));
        assert!(trend.unusual_growth);
        let forecast = trend.forecast.unwrap();
        assert_eq!(forecast.central_days, 2.5);
        assert!(forecast.earliest_days < 2.5 && forecast.latest_days > 2.5);
        assert!(
            analyse(&points[7..], 0, 5 << 30)
                .unwrap()
                .forecast
                .is_none()
        );
        assert!(analyse(&points, 1, 5 << 30).unwrap().forecast.is_none());
        let mut within_hours = point(10, samples[10].bytes, 10 << 30);
        within_hours.time += 60;
        let mut newer = points;
        newer.push(&within_hours);
        assert!(!analyse(&newer, 0, 5 << 30).unwrap().unusual_growth);
        let mut replaced = samples[6].clone();
        replaced.capacity[0].as_mut().unwrap().uuid = [2; 16];
        newer[6] = &replaced;
        assert!(analyse(&newer, 0, 5 << 30).unwrap().forecast.is_none());
        for (i, sample) in samples.iter_mut().enumerate() {
            sample.capacity[0].as_mut().unwrap().available =
                if i % 2 == 0 { 20 << 30 } else { 10 << 30 };
        }
        let points: Vec<_> = samples.iter().collect();
        assert!(analyse(&points, 0, 5 << 30).unwrap().forecast.is_none());
    }
}
